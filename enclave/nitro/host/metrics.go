package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	cllogger "github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-confidential-compute/types"
	"github.com/smartcontractkit/chainlink-confidential-compute/util"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	executionOutcomeSuccess       = "success"
	executionOutcomeError         = "error"
	executionFailureCapacity      = "capacity"
	executionFailureConflict      = "conflict"
	executionFailureInternal      = "internal"
	executionFailureInvalid       = "invalid_request"
	executionFailureProtocol      = "protocol"
	executionFailureTimeout       = "timeout"
	executionFailureTransport     = "transport"
	executionFailureUnknown       = "unknown"
	subCapabilityErrorDispatch    = "dispatch"
	subCapabilityErrorCapability  = "capability"
	subCapabilityErrorUnknown     = "unknown"
	enclaveMemoryPollInterval     = 5 * time.Second
	minEnclaveMemoryPollInterval  = 250 * time.Millisecond
	enclaveMemoryPollTimeout      = 30 * time.Second
	maxEnclaveMemoryResponseBytes = 64 * 1024
)

// guestCPUSampleInterval is the shortest window for guest CPU utilization,
// since the enclave reports CPU time in whole seconds.
const guestCPUSampleInterval = 5 * time.Second

var executionDurationBuckets = []float64{
	0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1,
	2.5, 5, 10, 30, 60, 120, 300, 600,
}

type executionMetrics interface {
	startExecution(executionMetadata, time.Duration) func(outcome, failureReason string)
	recordSubCapabilityFailure(errorType string)
}

type noopExecutionMetrics struct{}

func (noopExecutionMetrics) startExecution(executionMetadata, time.Duration) func(string, string) {
	return func(string, string) {}
}

func (noopExecutionMetrics) recordSubCapabilityFailure(string) {}

type enclaveMemorySnapshot struct {
	totalBytes      int64
	goRuntimeBytes  int64
	processRSSBytes int64
	availableBytes  int64
	peakRSSBytes    int64
}

type guestCPUUtilizationSample struct {
	value float64
}

type hostMetrics struct {
	// Post-quorum enclave execution time for one batch.
	executionDuration metric.Float64Histogram
	// End-to-end host HTTP handler time for one request.
	endpointDuration     metric.Float64Histogram
	resourcePollDuration metric.Float64Histogram
	// Time from the first matching request until quorum dispatch for one batch.
	quorumWaitDuration metric.Float64Histogram
	// Quorum wait plus post-quorum enclave execution time for one batch.
	totalDuration                 metric.Float64Histogram
	executionsStarted             metric.Int64Counter
	executionsRejected            metric.Int64Counter
	executionsInflight            metric.Int64ObservableGauge
	executionsInflightMax         metric.Int64ObservableGauge
	subCapabilityFailureTimestamp metric.Int64Gauge
	workflowActive                metric.Int64ObservableGauge
	workflowsActiveMax            metric.Int64ObservableGauge
	totalMemory                   metric.Int64ObservableGauge
	goRuntimeMemory               metric.Int64ObservableGauge
	processRSSMemory              metric.Int64ObservableGauge
	availableMemory               metric.Int64ObservableGauge
	peakRSSMemory                 metric.Int64ObservableGauge
	processCPUTime                metric.Int64Counter
	guestCPUUtilization           metric.Float64ObservableGauge
	appExits                      metric.Int64Counter

	now func() time.Time

	// Execution load, guarded by mu.
	mu               sync.Mutex
	inflight         int64
	inflightMax      int64
	workflowCountMax int64
	workflowRefs     map[string]int64

	// Latest enclave samples. Nil means that no series is currently available.
	// memory is written under memoryMu.
	memory         atomic.Pointer[enclaveMemorySnapshot]
	guestCPUSample atomic.Pointer[guestCPUUtilizationSample]

	// Memory extremes since the previous metric collection, guarded by
	// memoryMu. Nil means no poll succeeded during the current window.
	memoryMu     sync.Mutex
	memoryWindow *enclaveMemorySnapshot

	// Cumulative CPU baselines, written only by the memory-poll goroutine.
	lastProcessCPUSeconds    uint64
	hasProcessCPUBaseline    bool
	lastGuestCPUBusySeconds  uint64
	lastGuestCPUTotalSeconds uint64
	hasGuestCPUBaseline      bool
	lastGuestCPUSampleAt     time.Time
}

func newHostMetrics(meter metric.Meter) (*hostMetrics, error) {
	return newHostMetricsWithClock(meter, time.Now)
}

func newHostMetricsWithClock(meter metric.Meter, now func() time.Time) (*hostMetrics, error) {
	duration, err := meter.Float64Histogram(
		"confidential_compute.enclave.execution.duration",
		metric.WithDescription("Wall-clock duration of one post-quorum enclave execution"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(executionDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave execution duration histogram: %w", err)
	}
	endpointDuration, err := meter.Float64Histogram(
		"confidential_compute.enclave.host.endpoint.duration",
		metric.WithDescription("End-to-end wall-clock duration of an enclave host HTTP request"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(executionDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave host endpoint duration histogram: %w", err)
	}
	resourcePollDuration, err := meter.Float64Histogram(
		"confidential_compute.enclave.resource.poll.duration",
		metric.WithDescription("Host-observed wall-clock duration of a complete enclave resource poll, including vsock I/O, response decoding, and failed attempts"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave resource poll duration histogram: %w", err)
	}
	quorumWait, err := meter.Float64Histogram(
		"confidential_compute.enclave.execution.quorum_wait.duration",
		metric.WithDescription("Wall-clock duration from the first matching host request until quorum dispatch"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(executionDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave quorum wait duration histogram: %w", err)
	}
	total, err := meter.Float64Histogram(
		"confidential_compute.enclave.execution.total.duration",
		metric.WithDescription("Wall-clock duration from the first matching host request through enclave execution"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(executionDurationBuckets...),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave total execution duration histogram: %w", err)
	}
	started, err := meter.Int64Counter(
		"confidential_compute.enclave.executions.started",
		metric.WithDescription("Enclave executions dispatched after reaching quorum"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave executions started counter: %w", err)
	}
	rejected, err := meter.Int64Counter(
		"confidential_compute.enclave.executions.rejected",
		metric.WithDescription("Enclave executions rejected after dispatch"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave executions rejected counter: %w", err)
	}
	subCapabilityFailureTimestamp, err := meter.Int64Gauge(
		"confidential_compute.enclave.sub_capability.failure.timestamp",
		metric.WithDescription("Unix timestamp of the latest failed in-enclave sub-capability call observed by the host"),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, fmt.Errorf("create sub-capability failure timestamp gauge: %w", err)
	}
	appExits, err := meter.Int64Counter(
		"confidential_compute.enclave.app.exits",
		metric.WithDescription("Enclave application exits reported by the enclave supervisor"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave app exits counter: %w", err)
	}
	inflight, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.executions.inflight",
		metric.WithDescription("Actual enclave executions currently in flight in this host"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave executions in-flight gauge: %w", err)
	}
	inflightMax, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.executions.inflight.max",
		metric.WithDescription("Maximum enclave executions in flight since the previous metric collection"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create maximum enclave executions in-flight gauge: %w", err)
	}
	metrics := &hostMetrics{
		executionDuration:             duration,
		endpointDuration:              endpointDuration,
		resourcePollDuration:          resourcePollDuration,
		quorumWaitDuration:            quorumWait,
		totalDuration:                 total,
		executionsStarted:             started,
		executionsRejected:            rejected,
		appExits:                      appExits,
		executionsInflight:            inflight,
		executionsInflightMax:         inflightMax,
		subCapabilityFailureTimestamp: subCapabilityFailureTimestamp,
		now:                           now,
		workflowRefs:                  make(map[string]int64),
	}
	active, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.workflow.active",
		metric.WithDescription("Whether a workflow has an enclave execution in flight in this host"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create active workflow gauge: %w", err)
	}
	activeMax, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.workflows.active.max",
		metric.WithDescription("Maximum distinct workflows executing since the previous metric collection"),
		metric.WithUnit("1"),
	)
	if err != nil {
		return nil, fmt.Errorf("create maximum active workflows gauge: %w", err)
	}
	goRuntimeMemory, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.memory.go_runtime",
		metric.WithDescription("Highest memory mapped by the enclave Go runtime since the previous metric collection, quantized to the nearest MiB inside the enclave"),
		metric.WithUnit("By"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave Go runtime memory gauge: %w", err)
	}
	totalMemory, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.memory.total",
		metric.WithDescription("Total RAM of the enclave guest (/proc/meminfo MemTotal), quantized to the nearest MiB inside the enclave; the denominator for memory-pressure ratios"),
		metric.WithUnit("By"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave total memory gauge: %w", err)
	}
	processRSSMemory, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.memory.rss",
		metric.WithDescription("Highest resident memory of the enclave process since the previous metric collection, including native Wasmtime allocations, quantized to the nearest MiB inside the enclave"),
		metric.WithUnit("By"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave process RSS memory gauge: %w", err)
	}
	processCPUTime, err := meter.Int64Counter(
		"confidential_compute.enclave.process.cpu.time",
		metric.WithDescription("Cumulative user and system CPU time consumed by enclave server processes observed by this host, quantized to the nearest second inside the enclave"),
		metric.WithUnit("s"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave process CPU time counter: %w", err)
	}
	guestCPUUtilization, err := meter.Float64ObservableGauge(
		"confidential_compute.enclave.guest.cpu.utilization",
		metric.WithDescription("Fraction of enclave guest vCPU capacity busy with user, nice, system, IRQ, or softirq work over the latest sampling window of at least 5s; iowait and steal are non-busy and cumulative inputs are quantized to whole seconds inside the enclave"),
		metric.WithUnit("1"),
		metric.WithFloat64Callback(metrics.observeGuestCPUUtilization),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave guest CPU utilization gauge: %w", err)
	}

	availableMemory, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.memory.available",
		metric.WithDescription("Lowest guest RAM the enclave kernel reports as available (/proc/meminfo MemAvailable) since the previous metric collection, quantized to the nearest MiB inside the enclave; the headroom that total and RSS together cannot show"),
		metric.WithUnit("By"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave available memory gauge: %w", err)
	}
	peakRSSMemory, err := meter.Int64ObservableGauge(
		"confidential_compute.enclave.memory.rss_peak",
		metric.WithDescription("High-water mark of the enclave process's resident set (/proc/self/status VmHWM), quantized to the nearest MiB inside the enclave; monotonic, so a spike between two polls stays visible"),
		metric.WithUnit("By"),
	)
	if err != nil {
		return nil, fmt.Errorf("create enclave peak RSS memory gauge: %w", err)
	}

	metrics.workflowActive = active
	metrics.workflowsActiveMax = activeMax
	metrics.totalMemory = totalMemory
	metrics.goRuntimeMemory = goRuntimeMemory
	metrics.processRSSMemory = processRSSMemory
	metrics.availableMemory = availableMemory
	metrics.peakRSSMemory = peakRSSMemory
	metrics.processCPUTime = processCPUTime
	metrics.guestCPUUtilization = guestCPUUtilization
	_, err = meter.RegisterCallback(
		metrics.observeExecutionLoad,
		metrics.executionsInflight,
		metrics.executionsInflightMax,
		metrics.workflowActive,
		metrics.workflowsActiveMax,
	)
	if err != nil {
		return nil, fmt.Errorf("register enclave execution load callback: %w", err)
	}
	_, err = meter.RegisterCallback(
		metrics.observeEnclaveMemory,
		metrics.totalMemory,
		metrics.goRuntimeMemory,
		metrics.processRSSMemory,
		metrics.availableMemory,
		metrics.peakRSSMemory,
	)
	if err != nil {
		return nil, fmt.Errorf("register enclave memory callback: %w", err)
	}
	return metrics, nil
}

func (m *hostMetrics) recordSubCapabilityFailure(errorType string) {
	errorType = normalizeSubCapabilityErrorType(errorType)
	m.subCapabilityFailureTimestamp.Record(
		context.Background(),
		m.now().Unix(),
		metric.WithAttributes(attribute.String("error.type", errorType)),
	)
}

func normalizeSubCapabilityErrorType(errorType string) string {
	switch errorType {
	case subCapabilityErrorDispatch, subCapabilityErrorCapability:
		return errorType
	default:
		return subCapabilityErrorUnknown
	}
}

func (m *hostMetrics) recordEndpointDuration(ctx context.Context, endpoint string, duration time.Duration) {
	m.endpointDuration.Record(
		ctx,
		duration.Seconds(),
		metric.WithAttributes(attribute.String("endpoint", endpoint)),
	)
}

func (m *hostMetrics) observeExecutionLoad(_ context.Context, observer metric.Observer) error {
	m.mu.Lock()
	inflight := m.inflight
	inflightMax := m.inflightMax
	workflowsActiveMax := m.workflowCountMax
	workflowIDs := make([]string, 0, len(m.workflowRefs))
	for workflowID := range m.workflowRefs {
		workflowIDs = append(workflowIDs, workflowID)
	}
	// Peaks cover work that starts and finishes between exports. Resetting to the
	// current load preserves the maximum correctly across collection windows.
	m.inflightMax = inflight
	m.workflowCountMax = int64(len(m.workflowRefs))
	m.mu.Unlock()

	observer.ObserveInt64(m.executionsInflight, inflight)
	observer.ObserveInt64(m.executionsInflightMax, inflightMax)
	observer.ObserveInt64(m.workflowsActiveMax, workflowsActiveMax)
	for _, workflowID := range workflowIDs {
		observer.ObserveInt64(
			m.workflowActive,
			1,
			metric.WithAttributes(attribute.String("workflow.id", workflowID)),
		)
	}
	return nil
}

// Memory is sampled over vsock in a background goroutine. The callback only
// swaps in-memory snapshots, so metric collection never waits on the enclave.
// Each collection reports the extremes since the previous one, or the latest
// reading when no poll finished in between. Zero values are skipped so hosts
// polling an enclave that predates a field export no series instead of a
// bogus zero.
func (m *hostMetrics) observeEnclaveMemory(_ context.Context, observer metric.Observer) error {
	m.memoryMu.Lock()
	snapshot := m.memoryWindow
	m.memoryWindow = nil
	if snapshot == nil {
		snapshot = m.memory.Load()
	}
	m.memoryMu.Unlock()
	if snapshot == nil {
		return nil
	}

	for _, gauge := range []struct {
		instrument metric.Int64ObservableGauge
		value      int64
	}{
		{m.totalMemory, snapshot.totalBytes},
		{m.goRuntimeMemory, snapshot.goRuntimeBytes},
		{m.processRSSMemory, snapshot.processRSSBytes},
		{m.availableMemory, snapshot.availableBytes},
		{m.peakRSSMemory, snapshot.peakRSSBytes},
	} {
		if gauge.value > 0 {
			observer.ObserveInt64(gauge.instrument, gauge.value)
		}
	}
	return nil
}

func (m *hostMetrics) observeGuestCPUUtilization(_ context.Context, observer metric.Float64Observer) error {
	sample := m.guestCPUSample.Load()
	if sample != nil {
		observer.Observe(sample.value)
	}
	return nil
}

// recordEnclaveMemory updates resource metrics carried by the enclave's /memory response.
func (m *hostMetrics) recordEnclaveMemory(estimate types.MemoryEstimateResponse) {
	reading := &enclaveMemorySnapshot{
		totalBytes:      mibToBytes(estimate.TotalMB),
		goRuntimeBytes:  mibToBytes(estimate.UsedMB),
		processRSSBytes: mibToBytes(estimate.RSSMB),
		availableBytes:  mibToBytes(estimate.AvailableMB),
		peakRSSBytes:    mibToBytes(estimate.PeakRSSMB),
	}
	m.memoryMu.Lock()
	m.memory.Store(reading)
	m.memoryWindow = mergeMemoryExtremes(m.memoryWindow, reading)
	m.memoryMu.Unlock()

	m.recordProcessCPUTime(estimate.ProcessCPUSeconds)
	if now := m.now(); now.Sub(m.lastGuestCPUSampleAt) >= guestCPUSampleInterval {
		m.lastGuestCPUSampleAt = now
		m.recordGuestCPUUtilization(estimate.GuestCPUBusySeconds, estimate.GuestCPUTotalSeconds)
	}
}

// mergeMemoryExtremes folds a reading into a window, keeping the highest usage,
// the lowest available memory and the latest total. Zero means unavailable and
// never replaces a reported value. Snapshots are immutable once stored.
func mergeMemoryExtremes(window, reading *enclaveMemorySnapshot) *enclaveMemorySnapshot {
	if window == nil {
		return reading
	}
	merged := *window
	if reading.totalBytes > 0 {
		merged.totalBytes = reading.totalBytes
	}
	merged.goRuntimeBytes = max(merged.goRuntimeBytes, reading.goRuntimeBytes)
	merged.processRSSBytes = max(merged.processRSSBytes, reading.processRSSBytes)
	merged.peakRSSBytes = max(merged.peakRSSBytes, reading.peakRSSBytes)
	if reading.availableBytes > 0 && (merged.availableBytes == 0 || reading.availableBytes < merged.availableBytes) {
		merged.availableBytes = reading.availableBytes
	}
	return &merged
}

// recordProcessCPUTime expects ordered samples from the single memory-poll
// goroutine and is not safe for concurrent use.
func (m *hostMetrics) recordProcessCPUTime(current uint64) {
	// Zero also means unavailable, so it cannot establish or reset a baseline.
	if current == 0 {
		return
	}
	if !m.hasProcessCPUBaseline {
		m.lastProcessCPUSeconds = current
		m.hasProcessCPUBaseline = true
		// Publishes the starting point without replaying pre-observation CPU time.
		m.processCPUTime.Add(context.Background(), 0)
		return
	}

	var delta uint64
	if current < m.lastProcessCPUSeconds {
		// The enclave restarted, so its entire current value is new work.
		delta = current
	} else {
		delta = current - m.lastProcessCPUSeconds
	}
	m.lastProcessCPUSeconds = current

	// Records idle intervals as zero rather than gaps under delta temporality.
	m.processCPUTime.Add(context.Background(), saturatingInt64(delta))
}

// recordGuestCPUUtilization expects ordered samples from the single memory-poll
// goroutine and is not safe for concurrent use.
// Total is the availability sentinel because zero busy time is valid.
func (m *hostMetrics) recordGuestCPUUtilization(busy, total uint64) {
	if total == 0 || busy > total {
		m.hasGuestCPUBaseline = false
		m.guestCPUSample.Store(nil)
		return
	}

	previousBusy := m.lastGuestCPUBusySeconds
	previousTotal := m.lastGuestCPUTotalSeconds
	hadBaseline := m.hasGuestCPUBaseline
	// Every valid cumulative sample becomes the next baseline, even when its
	// interval is rejected below.
	m.lastGuestCPUBusySeconds = busy
	m.lastGuestCPUTotalSeconds = total
	m.hasGuestCPUBaseline = true

	if !hadBaseline || busy < previousBusy || total < previousTotal {
		m.guestCPUSample.Store(nil)
		return
	}

	totalDelta := total - previousTotal
	if totalDelta == 0 {
		// No new guest time means the last utilization value is still current.
		return
	}
	busyDelta := busy - previousBusy
	// Independent whole-second rounding can put busy one second ahead of total.
	if busyDelta > totalDelta && busyDelta-totalDelta == 1 {
		busyDelta = totalDelta
	}
	if busyDelta > totalDelta {
		m.guestCPUSample.Store(nil)
		return
	}

	m.guestCPUSample.Store(&guestCPUUtilizationSample{
		value: float64(busyDelta) / float64(totalDelta),
	})
}

// clearEnclaveMemory drops the latest reading after a failed poll, so memory
// gauges disappear once the current window's extremes are exported. It keeps
// the CPU baselines so recovery cannot replay cumulative process time.
func (m *hostMetrics) clearEnclaveMemory() {
	m.memoryMu.Lock()
	m.memory.Store(nil)
	m.memoryMu.Unlock()
	m.guestCPUSample.Store(nil)
}

// monitorEnclaveMemory keeps network I/O outside OTel callbacks and clears a
// cached sample after an error so an unreachable enclave cannot look healthy.
func (m *hostMetrics) monitorEnclaveMemory(
	ctx context.Context,
	client *http.Client,
	lggr cllogger.SugaredLogger,
	interval time.Duration,
	timeout time.Duration,
) {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			requestCtx, cancel := context.WithTimeout(ctx, timeout)
			err := m.collectEnclaveMemory(requestCtx, client)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				m.clearEnclaveMemory()
				lggr.Warnw("failed to collect enclave memory metrics",
					"event", "ENCLAVE_MEMORY_METRICS_ERR",
					"error", err)
			}
			timer.Reset(interval)
		}
	}
}

func (m *hostMetrics) collectEnclaveMemory(ctx context.Context, client *http.Client) (err error) {
	startedAt := m.now()
	defer func() {
		outcome := "success"
		if err != nil {
			outcome = "error"
		}
		m.resourcePollDuration.Record(ctx, m.now().Sub(startedAt).Seconds(),
			metric.WithAttributes(attribute.String("outcome", outcome)))
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vsockPrefix+types.MemoryPath, nil)
	if err != nil {
		return fmt.Errorf("create enclave memory request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request enclave memory: %w", err)
	}
	defer util.SafeClose(resp)

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEnclaveMemoryResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read enclave memory response: %w", err)
	}
	if len(body) > maxEnclaveMemoryResponseBytes {
		return fmt.Errorf("enclave memory response exceeds %d bytes", maxEnclaveMemoryResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enclave memory endpoint returned status %d", resp.StatusCode)
	}

	var estimate types.MemoryEstimateResponse
	if err := json.Unmarshal(body, &estimate); err != nil {
		return fmt.Errorf("decode enclave memory response: %w", err)
	}
	m.recordEnclaveMemory(estimate)
	return nil
}

// MemoryEstimateResponse contains integer MiB values deliberately quantized
// inside the enclave. This changes only the OTel unit; it does not add precision.
func mibToBytes(value uint64) int64 {
	const bytesPerMiB = uint64(1024 * 1024)
	if value > uint64(math.MaxInt64)/bytesPerMiB {
		return math.MaxInt64
	}
	return int64(value * bytesPerMiB)
}

func saturatingInt64(value uint64) int64 {
	if value > uint64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(value)
}

func (m *hostMetrics) startExecution(metadata executionMetadata, quorumWait time.Duration) func(string, string) {
	ctx := context.Background()
	baseAttrs := executionMetricAttributes(metadata)
	m.executionsStarted.Add(ctx, 1, metric.WithAttributes(baseAttrs...))
	m.quorumWaitDuration.Record(ctx, quorumWait.Seconds(), metric.WithAttributes(baseAttrs...))

	m.mu.Lock()
	startedAt := m.now()
	m.inflight++
	if m.inflight > m.inflightMax {
		m.inflightMax = m.inflight
	}
	if metadata.workflowID != "" {
		m.workflowRefs[metadata.workflowID]++
		if active := int64(len(m.workflowRefs)); active > m.workflowCountMax {
			m.workflowCountMax = active
		}
	}
	m.mu.Unlock()

	var once sync.Once
	return func(outcome, failureReason string) {
		once.Do(func() {
			if outcome != executionOutcomeSuccess {
				outcome = executionOutcomeError
				if failureReason == "" {
					failureReason = executionFailureUnknown
				}
			} else {
				failureReason = ""
			}

			m.mu.Lock()
			finishedAt := m.now()
			m.inflight--
			if metadata.workflowID != "" {
				m.workflowRefs[metadata.workflowID]--
				if m.workflowRefs[metadata.workflowID] == 0 {
					delete(m.workflowRefs, metadata.workflowID)
				}
			}
			m.mu.Unlock()

			duration := finishedAt.Sub(startedAt)
			if duration < 0 {
				duration = 0
			}
			attrs := executionResultAttributes(metadata, outcome, failureReason)
			options := metric.WithAttributes(attrs...)
			m.executionDuration.Record(ctx, duration.Seconds(), options)
			m.totalDuration.Record(ctx, (quorumWait + duration).Seconds(), options)
			if failureReason == executionFailureCapacity {
				m.executionsRejected.Add(ctx, 1, metric.WithAttributes(baseAttrs...))
			}
		})
	}
}

// recordAppExit counts an enclave application exit.
//
// Dimensioned so the cause is separable without alerting on log text: exit.code
// distinguishes a runtime fatal error (2) from a deliberate abort, and signal
// names the terminating signal when there was one ("killed" being what an OOM
// kill looks like). Both are bounded sets, so cardinality stays flat. The full
// os.ProcessState rendering, including any core dump, stays in the log line.
func (m *hostMetrics) recordAppExit(report types.CrashReport) {
	attrs := []attribute.KeyValue{attribute.Int("exit.code", report.ExitCode)}
	if report.Signal != "" {
		attrs = append(attrs, attribute.String("signal", report.Signal))
	}
	m.appExits.Add(context.Background(), 1, metric.WithAttributes(attrs...))
}

func executionMetricAttributes(metadata executionMetadata) []attribute.KeyValue {
	attrs := []attribute.KeyValue{attribute.String("app.id", metadata.appID)}
	if metadata.requestKind != "" {
		attrs = append(attrs, attribute.String("request.kind", metadata.requestKind))
	}
	return attrs
}

func executionResultAttributes(metadata executionMetadata, outcome, failureReason string) []attribute.KeyValue {
	attrs := executionMetricAttributes(metadata)
	attrs = append(attrs, attribute.String("outcome", outcome))
	if failureReason != "" {
		attrs = append(attrs, attribute.String("failure.reason", failureReason))
	}
	return attrs
}

func executionFailureReasonForStatus(status int) string {
	switch status {
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return executionFailureTimeout
	case http.StatusConflict:
		return executionFailureConflict
	case http.StatusTooManyRequests:
		return executionFailureCapacity
	}
	if status >= 400 && status < 500 {
		return executionFailureInvalid
	}
	if status >= 500 && status < 600 {
		return executionFailureInternal
	}
	return executionFailureUnknown
}
