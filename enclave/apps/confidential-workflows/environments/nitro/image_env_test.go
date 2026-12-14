package main

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

const stackCopyChildEnv = "IMAGE_GODEBUG_TEST_CHILD"

var pointerSink uintptr

// TestImageGodebug copies a goroutine stack that holds a non-pointer value in
// a pointer slot, once with the runtime defaults and once with the GODEBUG
// value the enclave image sets.
func TestImageGodebug(t *testing.T) {
	if os.Getenv(stackCopyChildEnv) == "1" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			holdAcrossStackCopy(8)
		}()
		<-done
		return
	}

	dockerfile, err := os.ReadFile("../../../../nitro/Dockerfile.cgo")
	require.NoError(t, err)
	match := regexp.MustCompile(`(?m)^ENV GODEBUG=(\S+)$`).FindSubmatch(dockerfile)
	require.NotNil(t, match, "Dockerfile.cgo must set GODEBUG")
	imageGodebug := string(match[1])

	run := func(godebug string) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestImageGodebug$") //nolint:gosec // re-runs this test binary
		for _, kv := range os.Environ() {
			if !strings.HasPrefix(kv, "GODEBUG=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		cmd.Env = append(cmd.Env, stackCopyChildEnv+"=1")
		if godebug != "" {
			cmd.Env = append(cmd.Env, "GODEBUG="+godebug)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	out, err := run("")
	require.Error(t, err, "the runtime defaults should reject the value")
	require.Contains(t, out, "invalid pointer found on stack")

	out, err = run(imageGodebug)
	require.NoError(t, err, out)
}

// holdAcrossStackCopy keeps v in a pointer-typed slot while the stack grows.
//
//go:noinline
func holdAcrossStackCopy(v uintptr) {
	p := *(*unsafe.Pointer)(unsafe.Pointer(&v))
	growStack(200)
	keepPointer(p)
}

//go:noinline
func keepPointer(p unsafe.Pointer) { pointerSink = uintptr(p) }

// growStack recurses n frames of about 1 KiB each.
//
//go:noinline
func growStack(n int) int {
	var pad [1024]byte
	pad[n%len(pad)] = byte(n)
	if n == 0 {
		return int(pad[0])
	}
	return growStack(n-1) + int(pad[n%len(pad)])
}
