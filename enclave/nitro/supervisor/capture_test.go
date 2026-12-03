package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsFatalLine(t *testing.T) {
	t.Parallel()

	for _, line := range []string{
		"panic: runtime error: index out of range [5] with length 3",
		"fatal error: concurrent map writes",
		"runtime: out of memory: cannot allocate 4194304-byte block",
		"unexpected fault address 0x7f1c2a400000",
		"[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x46b1c2]",
		"SIGABRT: abort",
		"SIGSEGV: segmentation violation",
		"goroutine 12 [running]:",
		"goroutine 1 gp=0xc000002380 m=nil [chan receive]:",
		"thread '<unnamed>' panicked at crates/wasmtime/src/runtime/vm.rs:10:5:",
	} {
		assert.True(t, isFatalLine([]byte(line)), line)
	}

	for _, line := range []string{
		`{"level":"error","msg":"panic: quoted in a log line"}`,
		"2026/12/02 21:14:04 http: panic serving 127.0.0.1:1234: boom",
		"panic(0x1234)",
		"runtime.gopark(0x0, 0x0)",
		"SIG: ",
		"SIGNAL lost",
		"goroutine count: 5",
		"goroutines: 12",
		"pan",
		"",
	} {
		assert.False(t, isFatalLine([]byte(line)), line)
	}
}

// The fatal line can arrive split across writes; everything before it is
// context and every byte still reaches the console.
func TestCrashCapture_StartsAtTheFatalLine(t *testing.T) {
	t.Parallel()

	var console bytes.Buffer
	capture := newCrashCapture(&console)

	writes := []string{
		`{"level":"info","msg":"one"}` + "\n" + `{"level":"info",`,
		`"msg":"two"}` + "\npan",
		"ic: boom\n\ngoroutine 7 [running]:\n",
		"main.work()\n\t/app/main.go:12 +0x1d\nexit status 2",
	}
	for _, w := range writes {
		n, err := capture.Write([]byte(w))
		require.NoError(t, err)
		assert.Equal(t, len(w), n)
	}

	output, omitted, context := capture.result()
	assert.Equal(t, "panic: boom\n\ngoroutine 7 [running]:\nmain.work()\n\t/app/main.go:12 +0x1d\nexit status 2", output)
	assert.Zero(t, omitted)
	assert.Equal(t, `{"level":"info","msg":"one"}`+"\n"+`{"level":"info","msg":"two"}`+"\n", context)
	assert.Equal(t, strings.Join(writes, ""), console.String())
}

func TestCrashCapture_FatalTextMidLineIsNotAStart(t *testing.T) {
	t.Parallel()

	capture := newCrashCapture(&bytes.Buffer{})
	long := strings.Repeat("x", 3*lineProbeBytes)
	input := `{"msg":"panic: quoted"}` + "\n" + long + "panic: mid-line\n" + "last line, unterminated"
	// Byte by byte, so every split point is exercised.
	for i := range len(input) {
		_, _ = capture.Write([]byte{input[i]})
	}

	output, omitted, context := capture.result()
	assert.Empty(t, output)
	assert.Zero(t, omitted)
	assert.Equal(t, input, context)
}

func TestCrashCapture_KeepsOnlyRecentContext(t *testing.T) {
	t.Parallel()

	capture := newCrashCapture(&bytes.Buffer{})
	line := strings.Repeat("l", 99) + "\n"
	for range 2 * stderrContextBytes / len(line) {
		_, _ = capture.Write([]byte(line))
	}
	_, _ = capture.Write([]byte("fatal error: all goroutines are asleep - deadlock!\n"))

	output, _, context := capture.result()
	assert.Equal(t, "fatal error: all goroutines are asleep - deadlock!\n", output)
	assert.Len(t, context, stderrContextBytes)
	assert.True(t, strings.HasSuffix(context, line))
}

// A dump larger than the limits keeps its start and its end.
func TestCrashCapture_BoundsLargeOutput(t *testing.T) {
	t.Parallel()

	capture := newCrashCapture(&bytes.Buffer{})
	first := "fatal error: concurrent map writes\n"
	last := "the very last line\n"
	filler := strings.Repeat("goroutine frame line\n", (crashOutputHeadBytes+3*crashOutputTailBytes)/21)
	full := first + filler + last
	// Uneven write sizes, so the limits fall inside writes.
	for rest := full; len(rest) > 0; {
		n := min(len(rest), 7001)
		_, _ = capture.Write([]byte(rest[:n]))
		rest = rest[n:]
	}

	output, omitted, _ := capture.result()
	wantOmitted := len(full) - crashOutputHeadBytes - crashOutputTailBytes
	assert.Equal(t, wantOmitted, omitted)
	assert.True(t, strings.HasPrefix(output, first))
	assert.True(t, strings.HasSuffix(output, last))
	assert.Contains(t, output, "bytes omitted ...]\n")

	head, tail := full[:crashOutputHeadBytes], full[len(full)-crashOutputTailBytes:]
	assert.True(t, strings.HasPrefix(output, head))
	assert.True(t, strings.HasSuffix(output, tail))
	assert.Less(t, len(output), crashOutputHeadBytes+crashOutputTailBytes+64)
}

// A stack the application outlived, such as one net/http logs for a recovered
// handler panic, must not stand in for the fatal output that comes later.
func TestCrashCapture_DropsACaptureTheApplicationOutlived(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	capture := newCrashCapture(&bytes.Buffer{})
	capture.now = func() time.Time { return now }

	recovered := "2026/12/02 21:14:04 http: panic serving 127.0.0.1:1234: boom\n" +
		"goroutine 55 [running]:\nnet/http.(*conn).serve.func1()\n"
	_, _ = capture.Write([]byte(recovered))

	output, _, _ := capture.result()
	assert.True(t, strings.HasPrefix(output, "goroutine 55 [running]:\n"), "a fresh stack is kept until the application outlives it")

	now = now.Add(captureStaleAfter + time.Second)
	_, _ = capture.Write([]byte(`{"level":"info","msg":"still serving"}` + "\n"))
	_, _ = capture.Write([]byte("fatal error: concurrent map writes\n\ngoroutine 99 [running]:\n"))

	output, omitted, context := capture.result()
	assert.Equal(t, "fatal error: concurrent map writes\n\ngoroutine 99 [running]:\n", output)
	assert.Zero(t, omitted)
	assert.Equal(t, recovered+`{"level":"info","msg":"still serving"}`+"\n", context)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("console gone") }

// A failed console write must not surface: exec would stop draining the pipe and
// the application would block on its next stderr write.
func TestCrashCapture_WriteNeverFails(t *testing.T) {
	t.Parallel()

	capture := newCrashCapture(failingWriter{})
	n, err := capture.Write([]byte("panic: boom\n"))
	require.NoError(t, err)
	assert.Equal(t, 12, n)

	output, _, _ := capture.result()
	assert.Equal(t, "panic: boom\n", output)
}
