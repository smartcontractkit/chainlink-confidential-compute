package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/smartcontractkit/chainlink-common/pkg/capabilities/v2/actions/confidentialrelay"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/teeattestation"
	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/apps/confidential-workflows/gateway"
	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/attestor"
	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/combiner"
	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/keychain"
	signatureverifier "github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/signature-verifier"
	"github.com/smartcontractkit/chainlink-confidential-compute/types"
	"github.com/smartcontractkit/chainlink-confidential-compute/util"
	sdkpb "github.com/smartcontractkit/chainlink-protos/cre/go/sdk"
)

// sendWithRetry sends a JSON-RPC relay request and decodes/verifies the
// response bundle via verify, retrying on transient failures (gateway
// rotation, per-request timeout, transport error). The retry window is bounded
// by the dispatcher's injected retryTimeout (d.retryTimeout), independent of
// the per-attempt HTTP timeout on the gateway client; the caller's ctx bounds
// the overall call as usual.
//
// verify returns the quorum-verified result, or an error that is terminal: a
// well-formed JSON-RPC error from the relay, a bundle that does not decode, or
// a quorum-not-reached verdict — the relay answered, and an immediate retry
// won't change which signatures arrived. A JSON-RPC error reporting that the
// gateway could not reach the relay DON is an exception: no quorum result can
// exist yet, and the condition clears once the DON reconnects, so it is
// retried. So is the gateway's request-expiry error: the relay nodes
// memoize in-flight and completed responses, so a retry can still collect the
// signatures the expired attempt was still waiting on.
//
// Transient failures across attempts are gathered with errors.Join so the
// final error carries the full history, not just the last failure.
func sendWithRetry[T any](d *remoteDispatcher, ctx context.Context, what, method string, paramsJSON json.RawMessage, verify func(json.RawMessage) (T, error)) (T, error) {
	// The retry window is its own deadline (d.retryTimeout), so a slow caller
	// context does not stretch it and a short one still caps it.
	retryCtx, cancel := context.WithTimeout(ctx, d.retryTimeout)
	defer cancel()

	var transientErrs []error
	wrapErr := func(err error) error {
		if len(transientErrs) == 0 {
			return fmt.Errorf("sending %s: %w", what, err)
		}
		return fmt.Errorf("sending %s: %w (transient attempts: %w)", what, err, errors.Join(transientErrs...))
	}

	for {
		if err := retryCtx.Err(); err != nil {
			var zero T
			return zero, wrapErr(err)
		}

		resultJSON, err := d.client.SendRequest(retryCtx, method, paramsJSON)
		if err == nil {
			return verify(resultJSON)
		}

		// A well-formed JSON-RPC error means the relay answered with a terminal
		// condition; don't retry. The exception is a gateway that could not reach the
		// relay DON, which clears on its own once the node websockets are back.
		var rpcErr *gateway.RPCError
		if errors.As(err, &rpcErr) && !rpcErr.Retryable() {
			var zero T
			return zero, wrapErr(err)
		}

		// Transport-level failure (gateway rotation, proxy 5xx): retry.
		transientErrs = append(transientErrs, err)
		d.logger.Debugw("[remoteDispatcher] gateway attempt failed, retrying", "what", what, "err", err)
		select {
		case <-retryCtx.Done():
			var zero T
			return zero, wrapErr(retryCtx.Err())
		case <-time.After(d.retryBackoff):
		}
	}
}

// RemoteDispatcher dispatches requests to a relay DON via the Gateway.
// This enables WASM binaries to invoke remote capabilities and fetch secrets
// at runtime. A single instance is shared across all workflow executions;
// workflowID and requestID are passed per-call.
type RemoteDispatcher interface {
	// capRegDONName is the CapReg name of the workflow DON that signed the execution
	// (ExecutionAuth.CapRegDONName); it selects the config and the gateway route.
	CallCapability(ctx context.Context, capRegDONName string, workflowID string, owner string, executionID string, orgID string, req *sdkpb.CapabilityRequest) (*sdkpb.CapabilityResponse, error)
	GetSecrets(ctx context.Context, capRegDONName string, workflowID string, requestID [32]byte, req *sdkpb.GetSecretsRequest, owner string, executionID string, orgID string, signedRequests []types.SignedComputeRequest) ([]*sdkpb.SecretResponse, error)
	// SetConfig updates the dispatcher's per-DON enclave configs (MasterPublicKey,
	// threshold, etc.) after the enclave receives its on-chain configs.
	// configs must not be modified afterwards.
	SetConfig(configs *types.EnclaveConfigs)
}

// --- Implementation ---

type remoteDispatcher struct {
	client   *gateway.GatewayClient
	attestor attestor.Attestor
	configMu sync.RWMutex
	configs  *types.EnclaveConfigs
	logger   logger.Logger
	keychain keychain.Keychain
	combiner combiner.Combiner
	verifier signatureverifier.SignatureVerifier

	// retryBackoff paces successive gateway round-trips after a transient
	// transport failure (gateway rotation, proxy 5xx).
	retryBackoff time.Duration
	// retryTimeout bounds the full gateway retry window for one capability call
	// or secret fetch (all attempts, including backoffs), independent of the
	// per-attempt HTTP timeout on the gateway client.
	retryTimeout time.Duration
	// maxEncryptedSharesPerRelayResult caps the encrypted shares taken from one
	// relay-DON signer's result for one secret.
	maxEncryptedSharesPerRelayResult int
}

var _ RemoteDispatcher = (*remoteDispatcher)(nil)

func (d *remoteDispatcher) SetConfig(configs *types.EnclaveConfigs) {
	d.configMu.Lock()
	defer d.configMu.Unlock()
	d.configs = configs
}

// getConfig returns a coherent snapshot of the config of DON capRegDONName.
// Callers take one snapshot per request so a concurrent SetConfig cannot tear
// reads mid-execution.
func (d *remoteDispatcher) getConfig(capRegDONName string) (types.EnclaveConfig, error) {
	d.configMu.RLock()
	defer d.configMu.RUnlock()
	cfg, ok := d.configs.Get(capRegDONName)
	if !ok {
		return types.EnclaveConfig{}, fmt.Errorf("no enclave config for workflow DON %q", capRegDONName)
	}
	return cfg, nil
}

// NewRemoteDispatcher creates a RemoteDispatcher backed by a GatewayClient.
// The attestor creates Nitro attestation documents for relay DON validation.
// keychain and combiner are required for remote secret fetching (TDH2 decryption).
// verifier is used on the gateway->enclave hop to verify F+1 relay-DON
// signatures over the response before the enclave consumes it.
func NewRemoteDispatcher(
	client *gateway.GatewayClient,
	att attestor.Attestor,
	config types.EnclaveConfig,
	lggr logger.Logger,
	kc keychain.Keychain,
	comb combiner.Combiner,
	verifier signatureverifier.SignatureVerifier,
	retryBackoff, retryTimeout time.Duration,
	maxEncryptedSharesPerRelayResult int64,
) RemoteDispatcher {
	if retryBackoff <= 0 {
		retryBackoff = types.DefaultGatewayRetryBackoff
	}
	if retryTimeout <= 0 {
		retryTimeout = types.DefaultGatewayRetryTimeout
	}
	if maxEncryptedSharesPerRelayResult <= 0 {
		maxEncryptedSharesPerRelayResult = types.DefaultMaxEncryptedSharesPerRelayResult
	}
	configs := types.NewEnclaveConfigs()
	if !config.IsZero() {
		_ = configs.Set("", config) // fresh set: cannot overlap
	}
	return &remoteDispatcher{
		client:                           client,
		attestor:                         att,
		configs:                          configs,
		logger:                           lggr,
		keychain:                         kc,
		combiner:                         comb,
		verifier:                         verifier,
		retryBackoff:                     retryBackoff,
		retryTimeout:                     retryTimeout,
		maxEncryptedSharesPerRelayResult: int(maxEncryptedSharesPerRelayResult),
	}
}

func (d *remoteDispatcher) CallCapability(ctx context.Context, capRegDONName string, workflowID string, owner string, executionID string, orgID string, req *sdkpb.CapabilityRequest) (*sdkpb.CapabilityResponse, error) {
	payloadBytes, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshalling capability request: %w", err)
	}

	// Mirror capabilities/framework/executor.go: chainlink hands workflowOwner
	// to CC as a 40-char hex string without 0x prefix (see
	// chainlink core/services/workflows/v2/config.go:WorkflowOwner). The
	// relay-DON's params.Validate (chainlink-common
	// pkg/capabilities/v2/actions/confidentialrelay/types.go:validateOwnerAddress)
	// requires the canonical 0x-prefixed 20-byte hex form, so normalize here
	// before the params are hashed and shipped over the gateway.
	owner = util.HexToAddress(owner).String()

	cfg, err := d.getConfig(capRegDONName)
	if err != nil {
		return nil, err
	}
	// The legacy config ("") parses to default DON / shard 0.
	donName, shardIndex := types.ParseCapRegDONName(capRegDONName)
	params := confidentialrelay.CapabilityRequestParams{
		WorkflowID:            workflowID,
		Owner:                 owner,
		ExecutionID:           executionID,
		OrgID:                 orgID,
		ReferenceID:           strconv.Itoa(int(req.GetCallbackId())),
		CapabilityID:          req.GetId(),
		Payload:               base64.StdEncoding.EncodeToString(payloadBytes),
		EnclaveConfig:         enclaveConfigFor(cfg),
		WorkflowDonName:       donName,
		WorkflowDONShardIndex: shardIndex,
	}

	att, err := d.attest(confidentialrelay.DomainCapabilityExec, params)
	if err != nil {
		return nil, fmt.Errorf("creating attestation: %w", err)
	}
	params.Attestation = att

	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("marshalling params: %w", err)
	}

	// Retry the gateway round-trip on a transient failure (gateway rotation,
	// per-request timeout, or transport error). The next attempt re-fans-out,
	// and relay-node memoization makes repeated attempts cheap (nodes return
	// their already-signed result without re-executing). A well-formed JSON-RPC
	// error or a quorum-not-reached verdict are terminal: the relay answered,
	// and an immediate retry won't change which signatures arrived.
	result, err := sendWithRetry(d, ctx, "capability request", confidentialrelay.MethodCapabilityExec, paramsJSON,
		func(resultJSON json.RawMessage) (confidentialrelay.CapabilityResponseResult, error) {
			var bundle confidentialrelay.SignedCapabilityResponseBundle
			if err := json.Unmarshal(resultJSON, &bundle); err != nil {
				return confidentialrelay.CapabilityResponseResult{}, fmt.Errorf("unmarshalling capability response bundle: %w", err)
			}
			d.logger.Debugw("[remoteDispatcher] received capability response bundle", "rawBundleSize", len(bundle.Responses))
			entries, skipped := d.capabilityEntries(bundle, params)
			idx, qErr := d.selectQuorumResult("CallCapability", len(bundle.Responses), skipped, entries, cfg)
			if qErr != nil {
				return confidentialrelay.CapabilityResponseResult{}, fmt.Errorf("verifying capability response: %w", qErr)
			}
			return bundle.Responses[idx].Result, nil
		})
	if err != nil {
		return nil, err
	}

	if result.Error != "" {
		return &sdkpb.CapabilityResponse{
			Response: &sdkpb.CapabilityResponse_Error{
				Error: result.Error,
			},
		}, nil
	}

	respBytes, err := base64.StdEncoding.DecodeString(result.Payload)
	if err != nil {
		return nil, fmt.Errorf("decoding capability response payload: %w", err)
	}

	var capResp sdkpb.CapabilityResponse
	if err := proto.Unmarshal(respBytes, &capResp); err != nil {
		return nil, fmt.Errorf("unmarshalling capability response proto: %w", err)
	}

	return &capResp, nil
}

// toRelaySignedComputeRequests copies the signed compute requests into the chainlink-common
// type so the relay reconstructs the same ComputeRequest.Hash the nodes signed.
func toRelaySignedComputeRequests(reqs []types.SignedComputeRequest) []confidentialrelay.SignedComputeRequest {
	if len(reqs) == 0 {
		return nil
	}
	out := make([]confidentialrelay.SignedComputeRequest, len(reqs))
	for i, r := range reqs {
		out[i] = confidentialrelay.SignedComputeRequest{
			ComputeRequest: confidentialrelay.ComputeRequest{
				RequestID:                    r.RequestID,
				ApplicationRequestID:         r.ApplicationRequestID,
				PublicData:                   r.PublicData,
				Ciphertexts:                  r.Ciphertexts,
				CiphertextNames:              r.CiphertextNames,
				EncryptedDecryptionKeyShares: r.EncryptedDecryptionKeyShares,
				EnclaveEphemeralPublicKey:    r.EnclaveEphemeralPublicKey,
				MasterPublicKey:              r.MasterPublicKey,
				AppID:                        r.AppID,
				Version:                      r.Version,
			},
			Signature: r.Signature,
		}
	}
	return out
}

// relayEntry is one decoded per-node response from the gateway bundle: the two
// hashes of its logical result, the node's single signature, its index in the
// original bundle so the caller can recover the chosen result, and a rendering
// of its fields for the quorum diagnostics.
//
// sigHash and groupHash differ only for results carrying per-node content that
// canonicalCapabilityPayload excludes. The node signed the result exactly as it
// sent it, so its signature must be verified against sigHash; groupHash is what
// decides which responses count as agreeing with each other.
type relayEntry struct {
	sigHash   [32]byte
	groupHash [32]byte
	signature confidentialrelay.RelayResponseSignature
	desc      string
	idx       int
}

// diag renders this entry and the outcome of verifying it for a quorum error.
func (e relayEntry) diag(outcome string) string {
	return fmt.Sprintf("[idx=%d group=%s sigHash=%s %s %s]", e.idx, shortHash(e.groupHash), shortHash(e.sigHash), outcome, e.desc)
}

// capabilityEntries decodes a capability response bundle into quorum entries,
// returning diagnostics for any response whose hash could not be computed at all
// (a response that fails params.Validate, which no signature can rescue).
func (d *remoteDispatcher) capabilityEntries(
	bundle confidentialrelay.SignedCapabilityResponseBundle,
	params confidentialrelay.CapabilityRequestParams,
) ([]relayEntry, []string) {
	entries := make([]relayEntry, 0, len(bundle.Responses))
	var skipped []string
	for i, r := range bundle.Responses {
		desc := describeCapabilityResult(r.Result)
		sigHash, err := r.Result.Hash(params)
		if err != nil {
			d.logger.Debugw("[remoteDispatcher] skipping relay response with unhashable result", "path", "CallCapability", "idx", i, "err", err)
			skipped = append(skipped, fmt.Sprintf("[idx=%d unhashable=%v %s]", i, err, desc))
			continue
		}

		groupHash := sigHash
		canonical, changed, err := canonicalCapabilityPayload(r.Result.Payload)
		switch {
		case err != nil:
			d.logger.Debugw("[remoteDispatcher] canonicalizing relay result failed", "path", "CallCapability", "idx", i, "err", err)
			desc += fmt.Sprintf(" canonical=failed(%v)", err)
		case changed:
			canonicalResult := r.Result
			canonicalResult.Payload = canonical
			h, err := canonicalResult.Hash(params)
			if err != nil {
				d.logger.Debugw("[remoteDispatcher] hashing canonicalized relay result failed", "path", "CallCapability", "idx", i, "err", err)
				desc += fmt.Sprintf(" canonical=unhashable(%v)", err)
			} else {
				groupHash = h
				desc += " canonical=reportSigsExcluded"
			}
		}

		entries = append(entries, relayEntry{
			sigHash:   sigHash,
			groupHash: groupHash,
			signature: r.Signature,
			desc:      desc,
			idx:       i,
		})
	}
	return entries, skipped
}

// requireRelayVerifier returns an error when no verifier or signer set is
// configured, since no relay response can be trusted without them.
func (d *remoteDispatcher) requireRelayVerifier(path string, cfg types.EnclaveConfig) error {
	if d.verifier == nil {
		d.logger.Errorw("[remoteDispatcher] relay-DON signature verification failed", "path", path, "reason", "verifier not configured")
		return fmt.Errorf("relay signature verifier not configured")
	}
	if len(cfg.Signers) == 0 {
		d.logger.Errorw("[remoteDispatcher] relay-DON signature verification failed", "path", path, "reason", "signer set not configured")
		return fmt.Errorf("DON signer set not configured")
	}
	return nil
}

// verifyRelaySigner verifies a relay-DON response signature over sigHash
// against the configured signers and returns the signer. Callers skip
// responses that fail.
func (d *remoteDispatcher) verifyRelaySigner(path string, idx int, sigHash [32]byte, sig confidentialrelay.RelayResponseSignature, cfg types.EnclaveConfig) ([]byte, error) {
	prefixed := confidentialrelay.RelayResponseSignaturePayload(sigHash)
	signer, err := d.verifier.VerifySignature(prefixed, sig.Signature, cfg.Signers)
	if err != nil {
		d.logger.Debugw("[remoteDispatcher] skipping invalid or foreign relay signature", "path", path, "idx", idx, "err", err)
		return nil, err
	}
	return signer, nil
}

// selectQuorumResult is the trust anchor on the gateway->enclave hop. The gateway
// is a dumb fan-in: it forwards every per-node response it collected, unverified,
// and may include invalid or foreign signatures injected by a compromised relay
// node. The enclave is what decides. We verify each response's signature against
// the relay-DON signer set, group the valid signers by response hash, and return
// the index of a response whose hash is backed by F+1 valid distinct signers.
//
// Signatures are verified against relayEntry.sigHash — the result exactly as the
// node signed it — while grouping uses relayEntry.groupHash, the hash of the
// canonical form (see canonicalCapabilityPayload). Canonicalization only decides
// which responses count as agreeing, never whether one is authentic, so it cannot
// admit a result no in-set signer stood behind. What it does mean is that the F+1
// signers attest the canonical form: for a consensus report, the report body rather
// than the report's own attributed signatures, which the Forwarder verifies onchain.
//
// Verification is tolerant: invalid or foreign signatures are skipped, not fatal,
// so noise a faulty node stuffs into the bundle cannot deny service. A faulty node
// can equivocate (validly sign two different results), but honest nodes sign only
// the true result, so a forged result reaches at most F valid signers (< F+1) and
// can never win; the true result reaches F+1 from the honest majority. The winner
// is therefore unique; the deterministic tie-break is purely defensive.
//
// We verify against EnclaveConfig.Signers / EnclaveConfig.F — the same signer set
// used to verify workflow-DON->enclave requests. The deployment invariant is that
// the workflow DON and the relay DON are the same DON wearing two hats. If that
// ever changes, this is the spot to introduce a separate RelayDON signer set.
func (d *remoteDispatcher) selectQuorumResult(path string, rawBundleSize int, skipped []string, entries []relayEntry, cfg types.EnclaveConfig) (int, error) {
	if err := d.requireRelayVerifier(path, cfg); err != nil {
		return 0, err
	}
	required := int(cfg.F) + 1

	// group hash -> set of valid distinct signer fingerprints, plus the first
	// bundle index that contributed a valid signature for that hash. Any response
	// in the winning group is equally valid, so the first one is returned.
	signersByHash := make(map[[32]byte]map[[32]byte]struct{})
	firstIdxByHash := make(map[[32]byte]int)
	validSignatures := 0
	invalidSignatures := 0
	diags := make([]string, 0, len(entries))
	for _, e := range entries {
		signer, err := d.verifyRelaySigner(path, e.idx, e.sigHash, e.signature, cfg)
		if err != nil {
			invalidSignatures++
			diags = append(diags, e.diag(fmt.Sprintf("signature=invalid(%v) claimedSigner=%s", err, shortBytes(e.signature.Signer))))
			continue
		}
		validSignatures++
		diags = append(diags, e.diag("signature=valid signer="+shortBytes(signer)))
		set, ok := signersByHash[e.groupHash]
		if !ok {
			set = make(map[[32]byte]struct{})
			signersByHash[e.groupHash] = set
			firstIdxByHash[e.groupHash] = e.idx
		}
		set[sha256.Sum256(signer)] = struct{}{}
	}

	// Collect the hashes that reached quorum and pick deterministically: most
	// valid signers first, then lexicographically smallest hash.
	type qualified struct {
		hash  [32]byte
		count int
	}
	var winners []qualified
	maxValidForAnyResult := 0
	tally := make([]string, 0, len(signersByHash))
	for h, set := range signersByHash {
		tally = append(tally, fmt.Sprintf("%s=%d", shortHash(h), len(set)))
		if len(set) > maxValidForAnyResult {
			maxValidForAnyResult = len(set)
		}
		if len(set) >= required {
			winners = append(winners, qualified{hash: h, count: len(set)})
		}
	}
	sort.Strings(tally)
	if len(winners) == 0 {
		// The per-entry detail is carried in the error as well as the log: the
		// error is what surfaces in the workflow's own logs, which is often the
		// only place a failure is observed.
		results := strings.Join(tally, " ")
		entryDetail := truncate(strings.Join(diags, " "), maxDiagLen)
		skippedDetail := truncate(strings.Join(skipped, " "), maxDiagLen)
		d.logger.Errorw("[remoteDispatcher] relay-DON quorum not reached",
			"path", path,
			"required", required,
			"rawBundleSize", rawBundleSize,
			"hashableEntries", len(entries),
			"unhashable", len(skipped),
			"validSignatures", validSignatures,
			"invalidSignatures", invalidSignatures,
			"distinctResults", len(signersByHash),
			"maxValidForAnyResult", maxValidForAnyResult,
			"signersByResult", results,
			"entries", entryDetail,
			"skippedEntries", skippedDetail,
		)
		return 0, fmt.Errorf("no relay-DON result reached quorum: need %d valid distinct signers (raw bundle %d, hashable %d, %d valid signatures, %d invalid, %d distinct results, max %d for any single result); signers by result: %s; entries: %s; skipped: %s",
			required, rawBundleSize, len(entries), validSignatures, invalidSignatures, len(signersByHash), maxValidForAnyResult,
			results, entryDetail, skippedDetail)
	}
	sort.Slice(winners, func(i, j int) bool {
		if winners[i].count != winners[j].count {
			return winners[i].count > winners[j].count
		}
		return bytes.Compare(winners[i].hash[:], winners[j].hash[:]) < 0
	})
	d.logger.Infow("[remoteDispatcher] relay-DON quorum reached",
		"path", path,
		"required", required,
		"validSigners", winners[0].count,
		"chosenIdx", firstIdxByHash[winners[0].hash],
		"rawBundleSize", rawBundleSize,
		"hashableEntries", len(entries),
		"unhashable", len(skipped),
		"validSignatures", validSignatures,
		"invalidSignatures", invalidSignatures,
		"distinctResults", len(signersByHash),
		"maxValidForAnyResult", maxValidForAnyResult,
		"signersByResult", strings.Join(tally, " "),
	)
	return firstIdxByHash[winners[0].hash], nil
}

// attest creates a Nitro attestation of the params content.
// The UserData is SHA-256(DomainSeparator + "\n" + domainTag + "\n" + paramsJSON).
func (d *remoteDispatcher) attest(domainTag string, content any) (string, error) {
	if d.attestor == nil {
		return "", nil
	}
	data, err := json.Marshal(content)
	if err != nil {
		return "", fmt.Errorf("marshalling attestation content: %w", err)
	}
	doc, err := d.attestor.CreateAttestation(teeattestation.DomainHash(domainTag, data))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(doc), nil
}

// enclaveConfigFor maps the enclave's local types.EnclaveConfig to the
// parallel confidentialrelay.EnclaveConfig struct that travels in every
// outgoing relay request. The relay-DON handler verifies the returned
// fields against onchain DON state before treating the attested request as
// trusted (Sigma Prime CL112-01 / PRIV-458).
func enclaveConfigFor(c types.EnclaveConfig) *confidentialrelay.EnclaveConfig {
	signers := make([][]byte, len(c.Signers))
	for i, s := range c.Signers {
		dup := make([]byte, len(s))
		copy(dup, s)
		signers[i] = dup
	}
	mpk := append([]byte(nil), c.MasterPublicKey...)
	return &confidentialrelay.EnclaveConfig{
		Signers:         signers,
		MasterPublicKey: mpk,
		T:               c.T,
		F:               c.F,
	}
}
