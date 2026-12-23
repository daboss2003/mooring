package alert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingListener accepts on addr and counts every connection that reaches it. ok is
// false when the address family isn't available on this machine.
func countingListener(t *testing.T, network, addr string, n *atomic.Int32) (port int, ok bool) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		return 0, false
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, true
}

// The SMTP channel goes through the same guard as the webhook channels: the address it
// actually dials (after DNS) may not be loopback or link-local. The error is the guard's
// own (not a connection refusal), and nothing ever connects.
func TestSMTPRefusesLoopbackAndLinkLocal(t *testing.T) {
	var accepted atomic.Int32
	port, ok := countingListener(t, "tcp4", "127.0.0.1:0", &accepted)
	if !ok {
		t.Fatal("cannot listen on 127.0.0.1")
	}
	// ::1 on the same port when the machine has IPv6 loopback, so a dial to ::1 or to
	// localhost's IPv6 address would be counted too.
	countingListener(t, "tcp6", fmt.Sprintf("[::1]:%d", port), &accepted)

	n := Notification{Title: "t", Body: "b"}
	for _, host := range []string{"127.0.0.1", "localhost", "::1"} {
		// Port is not 465, so Send takes the STARTTLS path.
		c := smtpChannel{Host: host, Port: port, From: "alerts@example.com", To: "ops@example.com", Username: "u", Password: "p"}
		err := c.Send(context.Background(), n)
		if !errors.Is(err, errBlockedTarget) {
			t.Errorf("STARTTLS send to %s: err = %v, want the guard's refusal", host, err)
		}
		if err != nil && !strings.Contains(err.Error(), "loopback/link-local") {
			t.Errorf("STARTTLS send to %s: error %q should name the refused address class", host, err)
		}
		// The implicit-TLS path (what port 465 selects), pointed at the listener.
		if cl, done, err := dialSMTP(context.Background(), host, port, true, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); !errors.Is(err, errBlockedTarget) {
			if cl != nil {
				done()
			}
			t.Errorf("implicit-TLS dial to %s: err = %v, want the guard's refusal", host, err)
		}
		// And Send itself with port 465.
		c.Port = 465
		if err := c.Send(context.Background(), n); !errors.Is(err, errBlockedTarget) {
			t.Errorf("port-465 send to %s: err = %v, want the guard's refusal", host, err)
		}
	}

	// The cloud metadata address is refused before any packet leaves: no 10 s connect wait.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err := smtpChannel{Host: "169.254.169.254", Port: 25, From: "alerts@example.com", To: "ops@example.com"}.Send(ctx, n)
	if !errors.Is(err, errBlockedTarget) {
		t.Errorf("send to 169.254.169.254:25: err = %v, want the guard's refusal", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("metadata refusal took %v; the guard should refuse before connecting", el)
	}

	if got := accepted.Load(); got != 0 {
		t.Errorf("%d connection(s) reached the loopback listener; the guard must refuse before connecting", got)
	}
}

// allowLoopbackDials lets the guarded dialer reach a test listener on loopback.
func allowLoopbackDials(t *testing.T) {
	t.Helper()
	prev := dialBlocked
	dialBlocked = func(netip.Addr) bool { return false }
	t.Cleanup(func() { dialBlocked = prev })
}

// stallServer accepts connections, writes greeting (if any) and then never says another
// word. Connections are closed when the test ends, so a Send that ignores its limits is
// released after the failure is recorded.
func stallServer(t *testing.T, greeting string) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			if greeting != "" {
				_, _ = c.Write([]byte(greeting))
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// One stuck SMTP server must not hold up alert delivery: Send stops at the caller's
// deadline, at a cancel, and at its own conversation limit when the caller sets none.
func TestSMTPSendHonoursDeadline(t *testing.T) {
	allowLoopbackDials(t)
	silent := stallServer(t, "")
	greets := stallServer(t, "220 mx.example.com ESMTP\r\n")

	type sendFn func(ctx context.Context, port int) error
	viaSend := func(ctx context.Context, port int) error {
		return smtpChannel{Host: "127.0.0.1", Port: port, From: "alerts@example.com", To: "ops@example.com"}.Send(ctx, Notification{Title: "t"})
	}
	viaImplicitTLS := func(ctx context.Context, port int) error {
		cl, done, err := dialSMTP(ctx, "127.0.0.1", port, true, &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
		if err == nil {
			done()
			_ = cl
			return errors.New("dial unexpectedly succeeded")
		}
		return err
	}

	run := func(t *testing.T, name string, ctx context.Context, port int, send sendFn) {
		t.Helper()
		start := time.Now()
		res := make(chan error, 1)
		go func() { res <- send(ctx, port) }()
		select {
		case err := <-res:
			if err == nil {
				t.Errorf("%s: send to a stalled server succeeded", name)
			}
			if el := time.Since(start); el > 2*time.Second {
				t.Errorf("%s: returned after %v, want about 1 s at most", name, el)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: Send still blocked after 5 s; the stalled server holds up delivery", name)
		}
	}

	for _, srv := range []struct {
		name string
		port int
	}{{"never greets", silent}, {"greets then stalls", greets}} {
		for _, path := range []struct {
			name string
			send sendFn
		}{{"starttls", viaSend}, {"implicit tls", viaImplicitTLS}} {
			label := srv.name + "/" + path.name

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			run(t, label+"/ctx deadline", ctx, srv.port, path.send)
			cancel()

			// A cancel with no deadline on the context.
			ctx, cancel = context.WithCancel(context.Background())
			timer := time.AfterFunc(200*time.Millisecond, cancel)
			run(t, label+"/ctx cancel", ctx, srv.port, path.send)
			timer.Stop()
			cancel()
		}
	}

	// No deadline and no cancel from the caller: the conversation limit ends it.
	prev := smtpIOTimeout
	smtpIOTimeout = 300 * time.Millisecond
	t.Cleanup(func() { smtpIOTimeout = prev })
	for _, srv := range []struct {
		name string
		port int
	}{{"never greets", silent}, {"greets then stalls", greets}} {
		run(t, srv.name+"/own limit", context.Background(), srv.port, viaSend)
		run(t, srv.name+"/own limit/implicit tls", context.Background(), srv.port, viaImplicitTLS)
	}
}

// The port is checked when the channel is saved.
func TestSMTPChannelPortRange(t *testing.T) {
	for _, port := range []int{0, -1, 65536} {
		cfg := fmt.Sprintf(`{"host":"smtp.example.com","port":%d,"username":"","password":"","from":"a@example.com","to":"b@example.com"}`, port)
		if _, err := BuildChannel("smtp", []byte(cfg)); err == nil {
			t.Errorf("port %d accepted", port)
		}
	}
	if _, err := BuildChannel("smtp", []byte(`{"host":"smtp.example.com","port":587,"username":"","password":"","from":"a@example.com","to":"b@example.com"}`)); err != nil {
		t.Errorf("valid smtp config rejected: %v", err)
	}
}
