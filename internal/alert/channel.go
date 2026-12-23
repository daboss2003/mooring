package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Notification is the rendered alert handed to a channel. Title/Body are
// plain-text with minimal markdown — there is no template engine (plan §8: never
// one that could execute code).
type Notification struct {
	Title string
	Body  string
	Level string
}

// Channel delivers a Notification. Implementations use std-lib only.
type Channel interface {
	Send(ctx context.Context, n Notification) error
}

// BuildChannel constructs a channel from its kind + decrypted JSON config.
func BuildChannel(kind string, configJSON []byte) (Channel, error) {
	switch kind {
	case "webhook":
		return parseChannel[webhookChannel](configJSON)
	case "smtp":
		ch, err := parseChannel[smtpChannel](configJSON)
		if err != nil {
			return nil, err
		}
		if verr := ch.(smtpChannel).validate(); verr != nil {
			return nil, verr
		}
		return ch, nil
	case "gmail":
		ch, err := parseChannel[gmailChannel](configJSON)
		if err != nil {
			return nil, err
		}
		if verr := ch.(gmailChannel).validate(); verr != nil {
			return nil, verr
		}
		return ch, nil
	case "telegram":
		return parseChannel[telegramChannel](configJSON)
	case "slack":
		return parseChannel[slackChannel](configJSON)
	case "discord":
		return parseChannel[discordChannel](configJSON)
	case "ntfy":
		return parseChannel[ntfyChannel](configJSON)
	case "ntfy_managed":
		return parseChannel[ntfyManagedChannel](configJSON)
	default:
		return nil, fmt.Errorf("alert: unknown channel kind %q", kind)
	}
}

// ValidChannelKind reports whether kind is supported.
func ValidChannelKind(kind string) bool {
	switch kind {
	case "webhook", "smtp", "gmail", "telegram", "slack", "discord", "ntfy", "ntfy_managed":
		return true
	}
	return false
}

func parseChannel[T Channel](b []byte) (Channel, error) {
	var c T
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("alert: bad channel config: %w", err)
	}
	return c, nil
}

// --- SSRF-guarded outbound HTTP (plan §8 / §15 egress posture) ---

// errBlockedTarget rejects a dial to loopback/link-local (incl. the cloud
// metadata IP 169.254.169.254). Private/LAN is allowed so a self-hosted notifier
// (ntfy/gotify) still works; the metadata + loopback SSRF targets are killed.
var errBlockedTarget = errors.New("alert: refusing to deliver to a loopback/link-local address")

// dialBlocked is the guard's address rule. A var only so a test can reach a loopback
// listener.
var dialBlocked = func(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

// guardedDialer checks the address it actually connects to (after DNS, per attempt), so
// a name that resolves to loopback or the metadata IP is refused too.
func guardedDialer(timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	d.Control = func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || dialBlocked(ip) {
			return errBlockedTarget
		}
		return nil
	}
	return d
}

func guardedClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		// Never follow redirects (a 30x could bounce to a blocked target post-check).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:           guardedDialer(10 * time.Second).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			DisableKeepAlives:     true,
		},
	}
}

// sanitizeHTTPErr strips the (often SECRET-bearing) URL from an http.Client error
// before it is returned/logged/echoed: a Telegram bot token, or a Slack/Discord
// webhook URL, lives IN the request URL, and Go's *url.Error embeds that full URL
// (review: token/URL leak in errors → logs + the web test response). We surface
// only the underlying cause (timeout/refused/dns), never the URL.
func sanitizeHTTPErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("alert: delivery failed: %v", ue.Err)
	}
	return fmt.Errorf("alert: delivery failed")
}

func postJSON(ctx context.Context, target string, body any, hdr map[string]string) error {
	if !strings.HasPrefix(target, "https://") && !strings.HasPrefix(target, "http://") {
		return errors.New("alert: channel url must be http(s)")
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return errors.New("alert: bad channel url")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := guardedClient(20 * time.Second).Do(req)
	if err != nil {
		return sanitizeHTTPErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alert: channel returned status %d", resp.StatusCode)
	}
	return nil
}

func postText(ctx context.Context, target, body string, hdr map[string]string) error {
	return postTextWith(ctx, guardedClient(20*time.Second), target, body, hdr)
}

func postTextWith(ctx context.Context, client *http.Client, target, body string, hdr map[string]string) error {
	if !strings.HasPrefix(target, "https://") && !strings.HasPrefix(target, "http://") {
		return errors.New("alert: channel url must be http(s)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return errors.New("alert: bad channel url")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return sanitizeHTTPErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("alert: channel returned status %d", resp.StatusCode)
	}
	return nil
}

// loopbackClient dials ONLY loopback — the inverse of guardedClient. It is used solely
// by the managed-ntfy channel, whose publish target is Mooring's OWN ntfy on
// 127.0.0.1 (which guardedClient rightly blocks for every operator-supplied channel).
// The positive loopback check means even a tampered config can't turn it into an
// off-host SSRF.
func loopbackClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second}
	d.Control = func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Unmap().IsLoopback() {
			return errBlockedTarget
		}
		return nil
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			TLSHandshakeTimeout: 5 * time.Second,
			DisableKeepAlives:   true,
		},
	}
}

func isLoopbackHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// --- webhook (HMAC-signed) ---

type webhookChannel struct {
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

func (c webhookChannel) Send(ctx context.Context, n Notification) error {
	payload := map[string]string{"title": n.Title, "body": n.Body, "level": n.Level}
	b, _ := json.Marshal(payload)
	hdr := map[string]string{}
	if c.Secret != "" {
		mac := hmac.New(sha256.New, []byte(c.Secret))
		mac.Write(b)
		hdr["X-Mooring-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return postJSON(ctx, c.URL, json.RawMessage(b), hdr)
}

// --- slack / discord / ntfy / telegram (provider webhooks) ---

type slackChannel struct {
	WebhookURL string `json:"webhook_url"`
}

func (c slackChannel) Send(ctx context.Context, n Notification) error {
	return postJSON(ctx, c.WebhookURL, map[string]string{"text": n.Title + "\n" + n.Body}, nil)
}

type discordChannel struct {
	WebhookURL string `json:"webhook_url"`
}

func (c discordChannel) Send(ctx context.Context, n Notification) error {
	return postJSON(ctx, c.WebhookURL, map[string]string{"content": clip(n.Title+"\n"+n.Body, 1900)}, nil)
}

type ntfyChannel struct {
	URL   string `json:"url"` // base, e.g. https://ntfy.sh
	Topic string `json:"topic"`
	Token string `json:"token"` // optional bearer
}

func (c ntfyChannel) Send(ctx context.Context, n Notification) error {
	hdr := map[string]string{"X-Title": headerSafe(n.Title)}
	if c.Token != "" {
		hdr["Authorization"] = "Bearer " + c.Token
	}
	target := strings.TrimRight(c.URL, "/") + "/" + c.Topic
	return postText(ctx, target, n.Body, hdr)
}

// ntfyManagedChannel publishes to Mooring's OWN managed ntfy over loopback. URL is set
// by Mooring (a 127.0.0.1 publish endpoint), Token is the WRITE-only token. SubUser,
// SubPass and BaseURL are carried so the dashboard can show the operator how to
// subscribe; they are not used to send (the struct lists them so DisallowUnknownFields
// accepts the config). Send re-checks the target is loopback and uses the loopback-only
// client.
type ntfyManagedChannel struct {
	URL     string `json:"url"`
	Topic   string `json:"topic"`
	Token   string `json:"token"`
	SubUser string `json:"sub_user"`
	SubPass string `json:"sub_pass"`
	BaseURL string `json:"base_url"`
}

func (c ntfyManagedChannel) Send(ctx context.Context, n Notification) error {
	if !isLoopbackHTTPURL(c.URL) {
		return errors.New("alert: managed ntfy target must be loopback")
	}
	hdr := map[string]string{"X-Title": headerSafe(n.Title)}
	if c.Token != "" {
		hdr["Authorization"] = "Bearer " + c.Token
	}
	target := strings.TrimRight(c.URL, "/") + "/" + c.Topic
	return postTextWith(ctx, loopbackClient(20*time.Second), target, n.Body, hdr)
}

type telegramChannel struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

func (c telegramChannel) Send(ctx context.Context, n Notification) error {
	// The bot token MUST live in the Telegram API path; postJSON/sanitizeHTTPErr
	// strip the URL from any returned error so the token never leaks to logs/UI.
	target := "https://api.telegram.org/bot" + c.BotToken + "/sendMessage"
	return postJSON(ctx, target, map[string]string{"chat_id": c.ChatID, "text": n.Title + "\n" + n.Body}, nil)
}

// --- SMTP (TLS, header-injection-safe) ---

type smtpChannel struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	To       string `json:"to"`
}

func (c smtpChannel) Send(ctx context.Context, n Notification) error {
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return fmt.Errorf("alert: bad from address")
	}
	to, err := mail.ParseAddress(c.To)
	if err != nil {
		return fmt.Errorf("alert: bad to address")
	}
	// Build the message via discrete, header-safe fields — every interpolated
	// value is CR/LF/NUL-stripped so an attacker-controlled app/host name in the
	// subject can never inject a header / BCC (plan §8.4 red-team).
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", from.String())
	fmt.Fprintf(&msg, "To: %s\r\n", to.String())
	fmt.Fprintf(&msg, "Subject: %s\r\n", headerSafe(n.Title))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(strings.ReplaceAll(n.Body, "\r\n", "\n"))

	var auth smtp.Auth
	if c.Username != "" {
		auth = smtp.PlainAuth("", c.Username, c.Password, c.Host)
	}
	tlsCfg := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}

	if c.Port == 465 { // implicit TLS
		return sendImplicitTLS(ctx, c.Host, c.Port, tlsCfg, auth, from.Address, []string{to.Address}, msg.Bytes())
	}
	// STARTTLS path (587/25) — REQUIRE TLS (never send credentials in the clear).
	return sendStartTLS(ctx, c.Host, c.Port, tlsCfg, auth, from.Address, []string{to.Address}, msg.Bytes())
}

func (c smtpChannel) validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return errors.New("alert: the SMTP host is required")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("alert: the SMTP port must be between 1 and 65535 (587 for STARTTLS, 465 for TLS)")
	}
	return nil
}

// --- Gmail (a zero-config preset over SMTP) ---

// gmailChannel is the easy email option: the operator supplies only their Gmail address
// and a Google App Password, and Mooring fills in the SMTP details (smtp.gmail.com:587,
// STARTTLS) and reuses the header-injection-safe smtpChannel sender. NOTE: Gmail SMTP
// requires an App Password (16 chars, from a 2FA-enabled account) — a normal account
// password is rejected by Google.
type gmailChannel struct {
	Email    string `json:"email"`    // the Gmail address: SMTP username AND the From
	Password string `json:"password"` // a Google App Password (never the account password)
	To       string `json:"to"`       // recipient; defaults to Email (send to yourself) when empty
}

func (c gmailChannel) validate() error {
	if _, err := mail.ParseAddress(c.Email); err != nil {
		return errors.New("alert: the Gmail address is not a valid email")
	}
	if strings.TrimSpace(c.Password) == "" {
		return errors.New("alert: a Google App Password is required (a normal Gmail password will not work)")
	}
	if c.To != "" {
		if _, err := mail.ParseAddress(c.To); err != nil {
			return errors.New("alert: the recipient (to) is not a valid email")
		}
	}
	return nil
}

func (c gmailChannel) Send(ctx context.Context, n Notification) error {
	to := c.To
	if to == "" {
		to = c.Email // default: send the alerts to yourself
	}
	return smtpChannel{
		Host:     "smtp.gmail.com",
		Port:     587, // STARTTLS (the smtpChannel sender REQUIRES TLS)
		Username: c.Email,
		Password: c.Password,
		From:     c.Email,
		To:       to,
	}.Send(ctx, n)
}

// SMTP time limits: connecting may take smtpDialTimeout, and the whole conversation must
// end within smtpIOTimeout or the caller's context, whichever comes first, so one stuck
// server can't hold up the channels after it. Vars so a test can lower them.
var (
	smtpDialTimeout = 10 * time.Second
	smtpIOTimeout   = 30 * time.Second
)

// dialSMTP connects to host:port through the guarded dialer and returns an SMTP client
// over the connection, wrapped in TLS first when implicitTLS (port 465). The client is
// bound to host, the NAME (TLS verification and PLAIN auth check it), never the dialed
// IP. done closes the client and ends the cancel watch; call it when finished.
func dialSMTP(ctx context.Context, host string, port int, implicitTLS bool, tlsCfg *tls.Config) (cl *smtp.Client, done func(), err error) {
	conn, err := guardedDialer(smtpDialTimeout).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		if errors.Is(err, errBlockedTarget) {
			return nil, nil, fmt.Errorf("%w (smtp host %s)", errBlockedTarget, headerSafe(host))
		}
		return nil, nil, smtpFail("alert: smtp dial failed", err)
	}
	deadline := time.Now().Add(smtpIOTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	// A deadline in the past fails every pending and later read/write at once, so a
	// cancelled context ends the conversation even when it carries no deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	var c net.Conn = conn
	if implicitTLS {
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			stop()
			_ = conn.Close()
			return nil, nil, smtpFail("alert: smtp tls handshake failed", err)
		}
		c = tc
	}
	cl, err = smtp.NewClient(c, host)
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, nil, smtpFail("alert: smtp server did not greet", err)
	}
	return cl, func() { stop(); _ = cl.Close() }, nil
}

// smtpFail returns msg, noting a timeout or cancel so a stuck server reads as one. The
// underlying error is dropped: it is shown in the dashboard's test-send response.
func smtpFail(msg string, err error) error {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (errors.As(err, &ne) && ne.Timeout()) {
		return errors.New(msg + " (timed out)")
	}
	return errors.New(msg)
}

func sendStartTLS(ctx context.Context, host string, port int, tlsCfg *tls.Config, auth smtp.Auth, from string, to []string, msg []byte) error {
	cl, done, err := dialSMTP(ctx, host, port, false, tlsCfg)
	if err != nil {
		return err
	}
	defer done()
	// Explicit EHLO (Extension would run it too, but swallow its error and report a
	// timeout as "no STARTTLS").
	if err := cl.Hello("localhost"); err != nil {
		return smtpFail("alert: smtp EHLO failed", err)
	}
	if ok, _ := cl.Extension("STARTTLS"); !ok {
		return errors.New("alert: SMTP server does not support STARTTLS (refusing to send in the clear)")
	}
	if err := cl.StartTLS(tlsCfg); err != nil {
		return smtpFail("alert: smtp starttls failed", err)
	}
	return finishSMTP(cl, auth, from, to, msg)
}

func sendImplicitTLS(ctx context.Context, host string, port int, tlsCfg *tls.Config, auth smtp.Auth, from string, to []string, msg []byte) error {
	cl, done, err := dialSMTP(ctx, host, port, true, tlsCfg)
	if err != nil {
		return err
	}
	defer done()
	return finishSMTP(cl, auth, from, to, msg)
}

func finishSMTP(cl *smtp.Client, auth smtp.Auth, from string, to []string, msg []byte) error {
	if auth != nil {
		if err := cl.Auth(auth); err != nil {
			return smtpFail("alert: smtp auth failed", err)
		}
	}
	if err := cl.Mail(from); err != nil {
		return smtpFail("alert: smtp MAIL failed", err)
	}
	for _, t := range to {
		if err := cl.Rcpt(t); err != nil {
			return smtpFail("alert: smtp RCPT failed", err)
		}
	}
	wc, err := cl.Data()
	if err != nil {
		return smtpFail("alert: smtp DATA failed", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close() // best effort: the write already failed and that is what's reported
		return smtpFail("alert: smtp write failed", err)
	}
	if err := wc.Close(); err != nil {
		return smtpFail("alert: smtp close failed", err)
	}
	return cl.Quit()
}

// headerSafe strips CR/LF/NUL so a value can never inject an email/HTTP header.
func headerSafe(s string) string {
	return clip(strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(s), 200)
}

func clip(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}
