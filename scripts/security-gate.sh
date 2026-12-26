#!/usr/bin/env bash
# security-gate.sh — the §15 Security Assurance Program entrypoint (milestone M12).
#
# It runs the IN-REPO gates (always, fail-closed: these need no external binary and
# are the shippability bar) and then each EXTERNAL tool IF it is installed (CI
# installs them; a dev box without them still gets the in-repo gates). A missing
# external tool is reported as SKIPPED, never silently passed.
#
# Usage:
#   scripts/security-gate.sh            # in-repo gates + any installed tools
#   FUZZTIME=30s scripts/security-gate.sh   # longer fuzz smoke (default 10s)
#
# Exit non-zero if any RUN gate fails. SKIPPED tools do not fail the gate locally,
# but CI must install them (see the matrix at the bottom) so they become RUN there.
set -uo pipefail
cd "$(dirname "$0")/.."

FUZZTIME="${FUZZTIME:-10s}"
fail=0
have() { command -v "$1" >/dev/null 2>&1; }
hr() { printf '\n=== %s ===\n' "$1"; }
run() { # run <label> <cmd...>
	local label="$1"; shift
	printf -- '--- %s\n' "$label"
	if "$@"; then printf 'PASS  %s\n' "$label"; else printf 'FAIL  %s\n' "$label"; fail=1; fi
}
skip() { printf 'SKIP  %s (not installed)\n' "$1"; }

hr "In-repo gates (always run; fail-closed)"
# go vet + the full test suite — this is where the Phase-1 custom static rules
# (internal/security), the Phase-3 authz route-posture matrix (internal/web), the
# Layer-A SBD invariants (internal/edge), and every other unit/abuse test live.
run "go vet ./..."            go vet ./...
run "go build ./..."          go build ./...
# internal/web alone runs for several minutes: past go test's default 10-minute limit per package on a slow machine.
run "go test ./..."           go test ./... -count=1 -timeout 30m
# The deploy-log masker runs on several goroutines at once (the deploy's own and docker's output readers), and a
# streamed response is written by its handler and its keepalive goroutine: these tests run again under the race
# detector, which catches unsynchronised access the tests alone can't see. The test names in
# internal/web/deploylogs_*_test.go, stream_test.go and stream_handlers_test.go match this pattern.
deploylog_race='Deploy(Log|Mask|Journal|Problems|Audit|SecretValues|Line|Text)|MaskDeployText|PreviewDeployError|PreviewJournal|StoreEnvEntries|ResetDeployMasks|StreamWriter|DeployStream|StreamDeployKeepalive|LifecycleKeepaliveWhileWaitingForTheSlot|LifecycleRecordsAfterTheClientLeft|ReclaimDisk(Keepalive|OutlivesTheRequest)|ProvisionDeployKeepaliveAndOutlivesTheRequest|SetupRun(KeepaliveAndOutlivesTheRequest|SlotWaitIsBounded|RecordsWaitAtMostTheirBound)|ProvisionDeployRecordsWaitAtMostTheirBound|LifecycleAuditWrittenForASlowClient|LifecycleRefusedWithTheSlotAuditedForASlowClient|LifecycleStopHeldAndRunWhileTheClientReadsNothing|ReclaimDiskBuildCacheFailureLineNeverDropped|SetupRunNeverWaitsForTheClientWithTheSlot|SetupCaptureWaitsForTheDatabaseAtMostItsBound|ProvisionDeployMountLinesNeverWaitForTheClientWithTheSlot|GitDeployRecords|GitFetchRecords|Fix3|Fix4Setup|Fix4AppDelete|Fix4Restart|Fix4DeletePages|Fix4Paced|SetupCaptureWithTheProductionKeepCount|ServiceLogsPing|Fix5|Fix6|Fix7|Fix8|Fix9|Fix10|Fix11|Fix12'
run "go test -race (deploy logs)"         go test -race -count=1 ./internal/deploylog/
run "go test -race (deploy-log masking)"  go test -race -count=1 -timeout 30m -run "$deploylog_race" ./internal/web/ ./cmd/mooring/
# The edge request history is written by the access-log reader and drained by its store's writer at once; the
# scaler's tests run a check on another goroutine.
run "go test -race (edge metrics)"        go test -race -count=1 ./internal/edgemetrics/
run "go test -race (scaler)"              go test -race -count=1 ./internal/scale/

hr "Phase-3 fuzz smoke (${FUZZTIME} each; zero panics/OOM/hangs)"
fuzz() { # fuzz <pkg> <FuzzName>
	run "fuzz $2" go test "./$1/" -run '^$' -fuzz "^$2\$" -fuzztime="$FUZZTIME"
}
fuzz internal/ops       FuzzParseDescriptor
fuzz internal/ops       FuzzParseHealth
fuzz internal/ops       FuzzParseQueues
fuzz internal/opsclient FuzzValidateRelPath
fuzz internal/web       FuzzSingleXFF
fuzz internal/web       FuzzConfinedUnder
fuzz internal/web       FuzzVerifyWebhookSig
fuzz internal/compose   FuzzInterpolateValidate
fuzz internal/compose   FuzzInterpolateLimit
fuzz internal/compose   FuzzDotEnvBound
fuzz internal/safefs    FuzzPaths
fuzz internal/cfgfile   FuzzRender
fuzz internal/builder   FuzzDockerignore
# Security logs: every line an app, the edge or a local user writes is hostile input.
fuzz internal/siem/query  FuzzParse
fuzz internal/siem/redact FuzzRedact
fuzz internal/siem/parse  FuzzAppLine
fuzz internal/siem/parse  FuzzEdgeAccess
fuzz internal/siem/parse  FuzzAuthLog
fuzz internal/siem/parse  FuzzJournal
fuzz internal/siem/feeds  FuzzParseSpamhaus
fuzz internal/siem/feeds  FuzzParseTor
fuzz internal/siem/feeds  FuzzParseDShield
fuzz internal/siem/feeds  FuzzDecodeSnapshot
fuzz internal/siem/enrich FuzzOpenDB
fuzz internal/siem/detect FuzzEvent
fuzz internal/siem/detect FuzzPatternMine
fuzz internal/edge        FuzzRenderBlocked
fuzz internal/edge        FuzzRenderGuard
fuzz internal/edge        FuzzGuardTraversal
fuzz internal/edge        FuzzNoticeFilter
fuzz internal/edge        FuzzCaddySums
fuzz internal/edge        FuzzCaddySumsSigned
fuzz internal/edge        FuzzRenderRedirect
fuzz internal/edge        FuzzRenderAPIDeploy
fuzz internal/edge        FuzzRedactWriterWebhookPaths
fuzz internal/edgemetrics FuzzParseAccessFull
fuzz internal/edgemetrics FuzzHistogramUnmarshal
fuzz internal/yamldiag    FuzzExplain
fuzz internal/settingsstore FuzzVerify
fuzz internal/config      FuzzEffective

hr "Phase-1 external static tools (run if installed)"
if have govulncheck; then run "govulncheck (zero reachable)" govulncheck ./...; else skip govulncheck; fi
if have staticcheck;  then run "staticcheck"                  staticcheck ./...;  else skip staticcheck;  fi
if have gosec;        then run "gosec"                        gosec -quiet ./...; else skip gosec;        fi
if have gitleaks;     then run "gitleaks (full history)"      gitleaks detect --no-banner --redact; else skip gitleaks; fi
if have trivy;        then run "trivy fs (HIGH/CRITICAL)"     trivy fs --quiet --severity HIGH,CRITICAL --exit-code 1 .; else skip trivy; fi

hr "Result"
if [ "$fail" -ne 0 ]; then
	echo "SECURITY GATE: FAILED"
	exit 1
fi
echo "SECURITY GATE: in-repo gates PASSED (ensure CI installs the SKIPPED tools)."

# CI must additionally provide, per §15 (out of scope for this script's box):
#   - govulncheck / staticcheck / gosec / gitleaks / trivy / grype installed (→ RUN)
#   - syft SBOM + cosign/SLSA provenance on the release artifact
#   - DAST (authenticated + unauthenticated) against a deployed instance
#   - the independent pentest cadence + systemd-posture drift-check
