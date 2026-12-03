package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-confidential-compute/types"
)

// superviseTestChildEnv selects the crash shape for the re-executed copy of this
// test binary that stands in for the enclave application.
const superviseTestChildEnv = "CC_SUPERVISOR_TEST_CHILD"

// A signalled child is how a wasmtime SIGSEGV or an OOM kill presents, and
// ExitCode reports -1 for it, so the signal has to be recovered separately.
func TestBuildCrashReport_SignalledChild(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("sh", "-c", "kill -SEGV $$")
	waitErr := cmd.Run()
	require.Error(t, waitErr)

	report := buildCrashReport("enclave-app", cmd.ProcessState, waitErr)
	assert.Equal(t, "enclave-app", report.App)
	assert.Equal(t, syscall.SIGSEGV.String(), report.Signal)
	// The kernel records ru_maxrss at termination, so the peak outlives the
	// child even though nothing polled it.
	assert.NotZero(t, report.PeakRSSBytes)
	assert.Equal(t, 128+int(syscall.SIGSEGV), report.ExitCode)
	// ProcessState's rendering carries the signal name, and " (core dumped)"
	// when the kernel dumped, which the structured fields cannot express.
	assert.Contains(t, report.Status, "signal: "+syscall.SIGSEGV.String())
	assert.Empty(t, report.Error, "an exit status is not a Wait failure")
}

func TestBuildCrashReport_NonZeroExit(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("sh", "-c", "exit 3")
	waitErr := cmd.Run()
	require.Error(t, waitErr)

	report := buildCrashReport("enclave-app", cmd.ProcessState, waitErr)
	assert.Equal(t, 3, report.ExitCode)
	assert.Empty(t, report.Signal)
	assert.Equal(t, "exit status 3", report.Status)
	assert.Empty(t, report.Error)
}

func TestBuildCrashReport_CleanExitStillReported(t *testing.T) {
	t.Parallel()

	cmd := exec.Command("sh", "-c", "exit 0")
	require.NoError(t, cmd.Run())

	report := buildCrashReport("enclave-app", cmd.ProcessState, nil)
	assert.Equal(t, 0, report.ExitCode)
	assert.Equal(t, "exit status 0", report.Status)
	assert.Empty(t, report.Signal)
	assert.Empty(t, report.Error)
}

// Wait failing is not an exit status: there is no process state to read, so the
// error text is the only thing distinguishing it from a startup guard's exit 1.
func TestBuildCrashReport_WaitFailure(t *testing.T) {
	t.Parallel()

	report := buildCrashReport("enclave-app", nil, errors.New("wait blew up"))
	assert.Equal(t, 1, report.ExitCode)
	assert.Equal(t, "wait blew up", report.Error)
	assert.Empty(t, report.Status)
	assert.Zero(t, report.PeakRSSBytes, "no process state means no rusage")
}

// The report, crash output included, has to survive a JSON round trip over vsock.
func TestCrashReport_RoundTripsOverAConnection(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	want := types.CrashReport{
		App:          "enclave-app",
		ExitCode:     137,
		Signal:       "killed",
		Status:       "signal: killed",
		PeakRSSBytes: 10 << 30,
		CrashOutput: "panic: boom\n\ngoroutine 7 [running]:\nmain.work(0xc000012345)\n" +
			"\t/app/main.go:12 +0x1d\n",
		CrashOutputOmittedBytes: 42,
		StderrContext:           `{"level":"info","msg":"last line"}` + "\n",
	}

	go func() { _ = json.NewEncoder(client).Encode(want) }()

	var got types.CrashReport
	require.NoError(t, json.NewDecoder(server).Decode(&got))
	assert.Equal(t, want, got)
}

// TestSupervise_EndToEnd drives the real supervise loop: it runs a child that
// dies, and the supervisor must outlive it and report its status. This is the
// property the whole design rests on — AWS's enclave init reboots the VM as soon
// as the process it forked exits, so the supervisor holding that slot is what
// buys the window to report at all.
//
// Crash shapes, because they present differently:
//   - "fatal": what a cgo SIGSEGV actually looks like. Go's runtime catches the
//     signal, prints to stderr and exits 2, so the wait status carries no signal.
//   - "killed": an uncatchable signal, as an OOM kill of the enclave presents.
//   - "panic": a real unrecovered panic on a spawned goroutine, printed by the
//     runtime itself.
//   - "silent": an exit with nothing the runtime would print.
func TestSupervise_EndToEnd(t *testing.T) {
	switch os.Getenv(superviseTestChildEnv) {
	case "fatal":
		fmt.Fprintln(os.Stderr, `{"level":"info","msg":"about to die"}`)
		fmt.Fprintln(os.Stderr, "fatal error: unexpected signal during runtime execution")
		fmt.Fprintln(os.Stderr, "[signal SIGSEGV: segmentation violation]")
		os.Exit(2)
	case "killed":
		fmt.Fprintln(os.Stderr, "panic: simulated enclave crash")
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {} // unreachable once the signal lands
	case "panic":
		parked := make(chan struct{})
		go superviseTestParkedGoroutine(parked)
		<-parked
		go func() { panic("supervise test: goroutine panic") }()
		select {} // unreachable once the panic lands
	case "silent":
		fmt.Fprintln(os.Stderr, `{"level":"error","msg":"giving up"}`)
		os.Exit(3)
	}

	for name, tc := range map[string]struct {
		mode       string
		wantSignal string
		wantCode   int
		wantStatus string
		// wantOutput must all appear in the crash output, in order.
		wantOutput  []string
		wantContext string
	}{
		"go runtime fatal": {
			mode:       "fatal",
			wantCode:   2,
			wantStatus: "exit status 2",
			wantOutput: []string{
				"fatal error: unexpected signal during runtime execution\n",
				"[signal SIGSEGV: segmentation violation]\n",
			},
			wantContext: `{"level":"info","msg":"about to die"}` + "\n",
		},
		"uncatchable signal": {
			mode:       "killed",
			wantSignal: syscall.SIGKILL.String(),
			wantCode:   128 + int(syscall.SIGKILL),
			wantStatus: "signal: " + syscall.SIGKILL.String(),
			wantOutput: []string{"panic: simulated enclave crash\n"},
		},
		"unrecovered panic": {
			mode:       "panic",
			wantCode:   2,
			wantStatus: "exit status 2",
			wantOutput: []string{
				"panic: supervise test: goroutine panic\n",
				"[running]:\n",
				// Another goroutine's stack, which only GOTRACEBACK=all prints.
				"superviseTestParkedGoroutine",
			},
		},
		"exit without fatal output": {
			mode:        "silent",
			wantCode:    3,
			wantStatus:  "exit status 3",
			wantContext: `{"level":"error","msg":"giving up"}` + "\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			// Stand in for the enclave app with this test binary, re-entered in
			// the mode that produces the crash shape under test.
			self, err := os.Executable()
			require.NoError(t, err)
			t.Setenv(superviseTestChildEnv, tc.mode)

			got := make(chan types.CrashReport, 1)
			origSink := reportSink
			reportSink = func(r types.CrashReport) { got <- r }
			t.Cleanup(func() { reportSink = origSink })

			code := supervise(self, []string{"-test.run=TestSupervise_EndToEnd"})

			select {
			case report := <-got:
				assert.Equal(t, tc.wantSignal, report.Signal)
				assert.Equal(t, tc.wantCode, report.ExitCode)
				assert.Equal(t, tc.wantStatus, report.Status)
				assert.NotZero(t, report.PeakRSSBytes)
				assert.Equal(t, report.ExitCode, code, "supervisor should surface the child's status")

				rest := report.CrashOutput
				for _, want := range tc.wantOutput {
					_, after, found := strings.Cut(rest, want)
					require.True(t, found, "crash output should contain %q after what precedes it:\n%s", want, report.CrashOutput)
					rest = after
				}
				if len(tc.wantOutput) == 0 {
					assert.Empty(t, report.CrashOutput)
				}
				assert.Zero(t, report.CrashOutputOmittedBytes)
				assert.Contains(t, report.StderrContext, tc.wantContext)
			default:
				t.Fatal("supervisor produced no crash report")
			}
		})
	}
}

// superviseTestParkedGoroutine blocks forever, so its frame is in every
// all-goroutine traceback of the test child.
//
//go:noinline
func superviseTestParkedGoroutine(parked chan<- struct{}) {
	close(parked)
	select {}
}

func TestChildEnv(t *testing.T) {
	t.Parallel()

	got := childEnv([]string{"PATH=/usr/bin", "GOTRACEBACK=single"})
	assert.Equal(t, []string{"PATH=/usr/bin", "GOTRACEBACK=single", "RUST_BACKTRACE=1", "RUST_LIB_BACKTRACE=0"}, got)

	got = childEnv([]string{"PATH=/usr/bin"})
	assert.Equal(t, []string{"PATH=/usr/bin", "GOTRACEBACK=all", "RUST_BACKTRACE=1", "RUST_LIB_BACKTRACE=0"}, got)
}

// The ACK is the delivery guarantee: the supervisor must not return — and so
// must not let the VM tear down — until the host confirms it logged the report.
func TestWriteCrashReport_WaitsForAck(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	report := types.CrashReport{App: "enclave-app", ExitCode: 137, Signal: "killed"}

	// Host side: decode, then hold off the ACK briefly so a send that ignored it
	// would finish early and fail the ordering assertion below.
	acked := make(chan struct{})
	go func() {
		var got types.CrashReport
		if err := json.NewDecoder(server).Decode(&got); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
		close(acked)
		_, _ = io.WriteString(server, types.CrashReportAck)
	}()

	require.NoError(t, writeCrashReport(client, report, time.Now().Add(crashReportTimeout)))

	select {
	case <-acked:
	default:
		t.Fatal("writeCrashReport returned before the host acknowledged")
	}
}

func TestWriteCrashReport_ErrorsWhenAckNeverArrives(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })

	// Host reads the report, then closes without acknowledging.
	go func() {
		var got types.CrashReport
		_ = json.NewDecoder(server).Decode(&got)
		_ = server.Close()
	}()

	err := writeCrashReport(client, types.CrashReport{App: "enclave-app"}, time.Now().Add(crashReportTimeout))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not acknowledged")
}

// A wrong token means port 5002 is answering with something other than the host
// listener, which should be reported rather than treated as success.
func TestWriteCrashReport_RejectsUnexpectedAck(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })

	go func() {
		var got types.CrashReport
		if err := json.NewDecoder(server).Decode(&got); err != nil {
			return
		}
		_, _ = io.WriteString(server, "nope")
	}()

	err := writeCrashReport(client, types.CrashReport{App: "enclave-app"}, time.Now().Add(crashReportTimeout))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected crash report acknowledgement")
}

// A host that is listening but never accepting must not hold the VM open:
// vsock.Dial carries no deadline of its own, so dialCrashReport imposes one.
func TestDialCrashReport_TimesOut(t *testing.T) {
	blocked := make(chan struct{})
	t.Cleanup(func() { close(blocked) })
	entered := make(chan struct{})
	withDialHost(t, func() (net.Conn, error) {
		close(entered)
		<-blocked
		return nil, errors.New("unreachable")
	})

	start := time.Now()
	conn, err := dialCrashReport(50 * time.Millisecond)
	// The abandoned dial has read dialHost by now, so restoring it cannot race.
	<-entered

	require.Error(t, err)
	assert.Nil(t, conn)
	assert.Contains(t, err.Error(), "timed out")
	assert.Less(t, time.Since(start), 5*time.Second, "dial must not block past its timeout")
}

// A connection that lands after the timeout is abandoned, and must be closed
// rather than left open behind a process that is about to exit.
func TestDialCrashReport_ClosesAbandonedConnection(t *testing.T) {
	late := make(chan struct{})
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })

	withDialHost(t, func() (net.Conn, error) {
		<-late
		return client, nil
	})

	_, err := dialCrashReport(20 * time.Millisecond)
	require.Error(t, err)

	close(late)

	// The abandoned connection is closed asynchronously; reading the far end
	// returns once it is.
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, readErr := server.Read(buf)
		done <- readErr
	}()

	select {
	case readErr := <-done:
		require.Error(t, readErr, "abandoned connection should have been closed")
	case <-time.After(10 * time.Second):
		t.Fatal("abandoned connection was never closed")
	}
}

func TestDialCrashReport_ReturnsConnection(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	withDialHost(t, func() (net.Conn, error) { return client, nil })

	conn, err := dialCrashReport(time.Second)
	require.NoError(t, err)
	assert.Equal(t, client, conn)
}

// withDialHost swaps the host dialer for the duration of a test. Tests using it
// cannot run in parallel, since dialHost is package state.
func withDialHost(t *testing.T, dial func() (net.Conn, error)) {
	t.Helper()
	orig := dialHost
	dialHost = dial
	t.Cleanup(func() { dialHost = orig })
}
