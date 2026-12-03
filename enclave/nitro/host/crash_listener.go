package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-confidential-compute/types"
)

const (
	// crashReportReadTimeout bounds a single report read so a stuck connection
	// cannot occupy the listener.
	crashReportReadTimeout = 30 * time.Second

	// crashReportMaxBytes caps a single report. The supervisor bounds the crash
	// output it sends to well under this, JSON escaping included.
	crashReportMaxBytes = 4 << 20

	// crashLogChunkBytes keeps one logged chunk below the 16 KiB a container
	// runtime writes as a single log line, after JSON escaping.
	crashLogChunkBytes = 6000

	// crashReportAckTimeout bounds the acknowledgement write. The peer is an
	// enclave waiting to die, so it will not linger.
	crashReportAckTimeout = 5 * time.Second
)

// serveCrashReports accepts enclave post-mortems until the listener is closed.
//
// The enclave's exit status is otherwise unrecoverable host-side: the enclave
// init computes it and then reboots the VM, and describe-enclaves exposes no
// exit code for a terminated enclave. The supervisor relays it here instead.
// Reports are logged at error level so they land in Loki alongside the rest of
// the host's output.
func serveCrashReports(listener net.Listener, lggr logger.Logger, metrics *hostMetrics) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go handleCrashReport(conn, lggr, metrics)
	}
}

func handleCrashReport(conn net.Conn, lggr logger.Logger, metrics *hostMetrics) {
	defer conn.Close() //nolint:errcheck // best-effort cleanup

	if err := conn.SetReadDeadline(time.Now().Add(crashReportReadTimeout)); err != nil {
		lggr.Errorw("failed to set crash report read deadline", "error", err)
		return
	}

	var report types.CrashReport
	if err := json.NewDecoder(io.LimitReader(conn, crashReportMaxBytes)).Decode(&report); err != nil {
		lggr.Errorw("failed to decode enclave crash report", "error", err)
		return
	}

	if metrics != nil {
		metrics.recordAppExit(report)
	}

	lggr.Errorw("enclave application exited",
		"app", report.App,
		"exitCode", report.ExitCode,
		"signal", report.Signal,
		"status", report.Status,
		"waitError", report.Error,
		"peakRSSBytes", report.PeakRSSBytes,
		"crashOutputBytes", len(report.CrashOutput),
		"crashOutputOmittedBytes", report.CrashOutputOmittedBytes,
		"stderrContextBytes", len(report.StderrContext),
	)
	logCrashText(lggr, report.App, "stderrContext", report.StderrContext)
	logCrashText(lggr, report.App, "crashOutput", report.CrashOutput)

	// Acknowledged only after logging, never before: the supervisor is holding
	// the enclave VM open waiting for this, so an ACK is a promise the report
	// survived. A failure here means the enclave may tear down before it knows,
	// but the report itself is already recorded.
	if err := conn.SetWriteDeadline(time.Now().Add(crashReportAckTimeout)); err != nil {
		lggr.Warnw("failed to set crash report ack deadline", "error", err)
		return
	}
	if _, err := io.WriteString(conn, types.CrashReportAck); err != nil {
		lggr.Warnw("failed to acknowledge enclave crash report", "error", err)
	}
}

// logCrashText logs text as numbered parts, each small enough to stay one log
// line. Reassemble a section by ordering its parts.
func logCrashText(lggr logger.Logger, app, section, text string) {
	chunks := chunkText(text, crashLogChunkBytes)
	for i, chunk := range chunks {
		lggr.Errorw("enclave crash output",
			"app", app,
			"section", section,
			"part", i+1,
			"parts", len(chunks),
			"text", chunk,
		)
	}
}

// chunkText splits text into pieces of at most size bytes, breaking at line
// ends where it can.
func chunkText(text string, size int) []string {
	var chunks []string
	for len(text) > 0 {
		if len(text) <= size {
			chunks = append(chunks, text)
			break
		}
		cut := strings.LastIndexByte(text[:size], '\n')
		if cut <= 0 {
			cut = size
		} else {
			cut++
		}
		chunks = append(chunks, text[:cut])
		text = text[cut:]
	}
	return chunks
}
