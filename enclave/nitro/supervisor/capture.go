package main

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// crashOutputHeadBytes and crashOutputTailBytes bound the fatal output kept
	// for the report. The start names the failure and the goroutine it happened
	// on; the end is what the runtime printed last.
	crashOutputHeadBytes = 384 << 10
	crashOutputTailBytes = 64 << 10

	// stderrContextBytes is how much stderr from before the fatal output is kept.
	stderrContextBytes = 8 << 10

	// lineProbeBytes is how much of a line is examined to decide whether it
	// starts the fatal output.
	lineProbeBytes = 64

	// captureStaleAfter is how long after a fatal-looking line the application
	// may keep writing before that line is taken as not fatal, e.g. the stack
	// net/http logs for a handler panic it recovered.
	captureStaleAfter = 30 * time.Second
)

// fatalLinePrefixes start the lines the Go runtime, or a Rust panic in a linked
// library, prints when the process is about to die.
var fatalLinePrefixes = [][]byte{
	[]byte("panic: "),
	[]byte("fatal error: "),
	[]byte("runtime: "),
	[]byte("unexpected fault address"),
	[]byte("[signal "),
	[]byte("thread '"),
}

// crashCapture is the application's stderr. It passes every byte through to out
// and keeps the fatal output, plus the stderr just before it, for the report.
type crashCapture struct {
	out io.Writer
	now func() time.Time

	mu sync.Mutex
	// context is the stderr written before the fatal output.
	context tailBuffer
	// line is the current line while it is still undecided.
	line []byte
	// lineDecided is set once the current line is known not to be fatal.
	lineDecided bool

	capturing    bool
	captureStart time.Time
	head         []byte
	tail         tailBuffer
	captured     int
}

func newCrashCapture(out io.Writer) *crashCapture {
	return &crashCapture{
		out:     out,
		now:     time.Now,
		context: tailBuffer{limit: stderrContextBytes},
		tail:    tailBuffer{limit: crashOutputTailBytes},
	}
}

// Write never fails: an error would stop exec's copy loop and leave the
// application blocked on a full stderr pipe.
func (c *crashCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.record(p)
	c.mu.Unlock()

	_, _ = c.out.Write(p)
	return len(p), nil
}

func (c *crashCapture) record(p []byte) {
	if c.capturing && c.now().Sub(c.captureStart) > captureStaleAfter {
		c.demote()
	}

	for len(p) > 0 && !c.capturing {
		segment := p
		newline := bytes.IndexByte(p, '\n')
		if newline >= 0 {
			segment = p[:newline+1]
		}
		p = p[len(segment):]

		if c.lineDecided {
			c.context.Write(segment)
		} else {
			c.line = append(c.line, segment...)
			switch {
			case isFatalLine(c.line):
				c.capturing = true
				c.captureStart = c.now()
				c.appendFatal(c.line)
				c.line = c.line[:0]
			case newline >= 0 || len(c.line) >= lineProbeBytes:
				c.context.Write(c.line)
				c.line = c.line[:0]
				c.lineDecided = true
			}
		}
		if newline >= 0 {
			c.lineDecided = false
		}
	}

	if len(p) > 0 {
		c.appendFatal(p)
	}
}

func (c *crashCapture) appendFatal(p []byte) {
	c.captured += len(p)
	if room := crashOutputHeadBytes - len(c.head); room > 0 {
		n := min(room, len(p))
		c.head = append(c.head, p[:n]...)
		p = p[n:]
	}
	c.tail.Write(p)
}

// demote moves a capture the application outlived into the context and goes
// back to looking for a fatal line.
func (c *crashCapture) demote() {
	c.context.Write(c.head)
	c.context.Write(c.tail.buf)
	c.head = c.head[:0]
	c.tail.buf = c.tail.buf[:0]
	c.captured = 0
	c.capturing = false
	// The demoted text may have ended mid-line; the rest of that line is not a
	// line start.
	c.lineDecided = c.context.endsMidLine()
}

// result returns the fatal output, the number of bytes cut from its middle, and
// the stderr that preceded it.
func (c *crashCapture) result() (crashOutput string, omitted int, context string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.capturing {
		c.context.Write(c.line)
		c.line = c.line[:0]
		return "", 0, string(c.context.buf)
	}

	omitted = c.captured - len(c.head) - len(c.tail.buf)
	out := bytes.Clone(c.head)
	if omitted > 0 {
		out = fmt.Appendf(out, "\n[... %d bytes omitted ...]\n", omitted)
	}
	out = append(out, c.tail.buf...)
	return string(out), omitted, string(c.context.buf)
}

func isFatalLine(line []byte) bool {
	for _, prefix := range fatalLinePrefixes {
		if bytes.HasPrefix(line, prefix) {
			return true
		}
	}
	return isSignalLine(line) || isGoroutineHeader(line)
}

// isSignalLine matches the runtime's "SIGSEGV: segmentation violation" form.
func isSignalLine(line []byte) bool {
	rest, ok := bytes.CutPrefix(line, []byte("SIG"))
	if !ok {
		return false
	}
	i := 0
	for i < len(rest) && rest[i] >= 'A' && rest[i] <= 'Z' {
		i++
	}
	return i > 0 && bytes.HasPrefix(rest[i:], []byte(": "))
}

// isGoroutineHeader matches a traceback's "goroutine 12 [running]:" line.
func isGoroutineHeader(line []byte) bool {
	rest, ok := bytes.CutPrefix(line, []byte("goroutine "))
	if !ok {
		return false
	}
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		i++
	}
	return i > 0 && i < len(rest) && rest[i] == ' '
}

// tailBuffer keeps the last limit bytes written to it.
type tailBuffer struct {
	limit int
	buf   []byte
}

func (t *tailBuffer) Write(p []byte) {
	if len(p) >= t.limit {
		t.buf = append(t.buf[:0], p[len(p)-t.limit:]...)
		return
	}
	if over := len(t.buf) + len(p) - t.limit; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	t.buf = append(t.buf, p...)
}

func (t *tailBuffer) endsMidLine() bool {
	return len(t.buf) > 0 && t.buf[len(t.buf)-1] != '\n'
}
