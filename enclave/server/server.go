// Package server implements the HTTP server that runs INSIDE the Nitro
// enclave VM (the EIF image), listening on vsock. It is the counterpart of
// the parent-instance host in enclave/nitro/host, which proxies selected
// endpoints to external callers. Everything here executes guest-side, so
// e.g. memory and sysinfo reads report the enclave guest, not the host.
package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/attestor"
	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/combiner"
	"github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/keychain"
	signatureverifier "github.com/smartcontractkit/chainlink-confidential-compute/enclave/services/signature-verifier"
	"github.com/smartcontractkit/chainlink-confidential-compute/types"
	"github.com/smartcontractkit/chainlink-confidential-compute/util"
)

// `enclaveServer` is a cloud provider-agnostic server that handles incoming requests to the enclave.
// It uses an injected attestor, keychain, signature verifier, combiner, and enclave application to process requests.
// It can export data to its logger and emitter.
type enclaveServer struct {
	app            types.EnclaveApp
	attestor       attestor.Attestor
	logger         *log.Logger
	keychains      map[string]keychain.Keychain
	newKeychain    func() keychain.Keychain
	verifier       signatureverifier.SignatureVerifier
	combiner       combiner.Combiner
	configs        *types.EnclaveConfigs
	emitter        types.Emitter
	configLock     sync.Mutex
	configSet      bool
	allowReconfig  bool
	inProgressReqs *util.Cache[struct{}]
	executedReqs   *util.Cache[struct{}]
	reqsLock       sync.RWMutex
	// pendingConfigVotes accumulates signed config-update votes keyed by
	// configVoteID(DON name, proposed config hash). Guarded by configLock.
	pendingConfigVotes *util.Cache[configVotes]
	// pubKeyAttestations caches attested /publicKeys responses keyed by the
	// attestation-content hash (PublicKeyHash).
	pubKeyAttestations *util.Cache[[]byte]
	// attestationGroup collapses concurrent pubKeyAttestations misses for the
	// same content into a single NSM attestation.
	attestationGroup singleflight.Group
}

// configVotes is the set of signer-public-key hashes that voted for a proposed config of DON donName.
type configVotes struct {
	donName string
	voters  map[[32]byte]struct{}
}

func configVoteID(donName string, configHash [32]byte) [32]byte {
	return sha256.Sum256(append([]byte(fmt.Sprintf("%d:%s", len(donName), donName)), configHash[:]...))
}

type RequestTemplate struct {
	URL         string   `json:"url"`
	Headers     []string `json:"headers"`
	Body        string   `json:"body"`
	Method      string   `json:"method"`
	ContentType string   `json:"contentType"`
}

// NewEnclaveServer creates a server with one keychain per DON. newKeychain
// creates the legacy single-config keychain and each named DON's keychain.
// A nil factory creates fresh box keychains with default settings.
func NewEnclaveServer(
	app types.EnclaveApp,
	attestor attestor.Attestor,
	logger *log.Logger,
	newKeychain func() keychain.Keychain,
	verifier signatureverifier.SignatureVerifier,
	combiner combiner.Combiner,
	emitter types.Emitter,
	config types.EnclaveConfig,
	allowReconfig bool,
) *enclaveServer {
	replayCacheTTL := types.DefaultKeypairExpiration
	inProgressReqs := util.NewBoundedCache[struct{}](&replayCacheTTL, nil, types.MaxReplayCacheEntries)
	executedReqs := util.NewBoundedCache[struct{}](&replayCacheTTL, nil, types.MaxReplayCacheEntries)
	configVoteTTL := types.ConfigVoteTTL
	pendingConfigVotes := util.NewCache[configVotes](&configVoteTTL, nil)
	pubKeyAttestationTTL := types.PublicKeyAttestationCacheTTL
	pubKeyAttestations := util.NewCache[[]byte](&pubKeyAttestationTTL, nil)

	configs := types.NewEnclaveConfigs()
	if !config.IsZero() {
		_ = configs.Set("", config) // fresh set: cannot overlap
	}
	if newKeychain == nil {
		newKeychain = func() keychain.Keychain {
			return keychain.NewBoxKeychain(logger, nil, nil, nil)
		}
	}
	legacyKeychain := newKeychain()

	return &enclaveServer{
		app:                app,
		attestor:           attestor,
		logger:             logger,
		keychains:          map[string]keychain.Keychain{"": legacyKeychain},
		newKeychain:        newKeychain,
		verifier:           verifier,
		combiner:           combiner,
		emitter:            emitter,
		configs:            configs,
		allowReconfig:      allowReconfig,
		inProgressReqs:     inProgressReqs,
		executedReqs:       executedReqs,
		pendingConfigVotes: pendingConfigVotes,
		pubKeyAttestations: pubKeyAttestations,
	}
}

// keychainForDON returns the isolated keychain for donName, creating it on
// first use. The empty name is the legacy single-config keychain.
func (s *enclaveServer) keychainForDON(donName string) keychain.Keychain {
	s.configLock.Lock()
	defer s.configLock.Unlock()
	if kc, ok := s.keychains[donName]; ok {
		return kc
	}
	kc := s.newKeychain()
	s.keychains[donName] = kc
	return kc
}

// Handler returns the HTTP handler for the enclave server.
// This is useful for wrapping the server with middleware (e.g. in tests).
func (s *enclaveServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/publicKeys", s.handleGetPublicKeys)
	mux.HandleFunc("POST /config", s.handleSetConfig)
	mux.HandleFunc("PATCH /config", s.handleUpdateConfig)
	mux.HandleFunc("POST "+types.SettingsPath, s.handleInjectSettings)
	mux.HandleFunc("/requests", s.handleExecute)
	mux.HandleFunc("GET "+types.MemoryPath, s.handleMemory)
	return mux
}

func (s *enclaveServer) Start(listener net.Listener) error {
	if err := http.Serve(listener, s.Handler()); err != nil {
		s.logger.Fatalf("server error: %v", err)
	}

	return nil
}

// handleGetPublicKeys handles the /publicKeys endpoint.
// It returns an attested payload containing its current public key for the given request.
// If a requestID query parameter is provided, the keychain maps that request to a specific
// keypair, ensuring all capability nodes get the same key for the same request even during rotation.
func (s *enclaveServer) handleGetPublicKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, fmt.Sprintf("method not allowed: %v", r.Method), http.StatusMethodNotAllowed)
		return
	}

	// Nodes name their DON; older nodes get the default config.
	s.configLock.Lock()
	donName := r.URL.Query().Get(types.SignerSetQueryParam)
	var config types.EnclaveConfig
	var ok bool
	if donName != "" {
		donName, config, ok = s.configs.LookupDON(donName)
	} else {
		donName, config, ok = s.configs.Default()
	}
	s.configLock.Unlock()

	if !ok || config.IsZero() {
		http.Error(w, "enclave config not set", http.StatusServiceUnavailable)
		return
	}

	// Parse requestID from query params if present. When provided, we return
	// a single keypair pinned to this request to avoid rotation race conditions.
	// Accepts both hex encoding (new clients) and base64 encoding (old clients)
	// for backwards compatibility.
	kc := s.keychainForDON(donName)
	var keypairs []keychain.Keypair
	requestIDParam := r.URL.Query().Get("requestID")
	if requestIDParam != "" {
		requestIDBytes, err := hex.DecodeString(requestIDParam)
		if err != nil || len(requestIDBytes) != 32 {
			// Fall back to base64 for backwards compatibility with older clients.
			requestIDBytes, err = base64.StdEncoding.DecodeString(requestIDParam)
			if err != nil || len(requestIDBytes) != 32 {
				http.Error(w, "invalid requestID: must be 32 bytes hex-encoded or base64-encoded", http.StatusBadRequest)
				return
			}
		}
		var requestID [32]byte
		copy(requestID[:], requestIDBytes)

		kp, err := kc.GetKeyPairForRequest(requestID)
		if err != nil {
			http.Error(w, fmt.Sprintf("error retrieving keypair for request: %v", err), http.StatusInternalServerError)
			return
		}
		keypairs = []keychain.Keypair{kp}
	} else {
		var err error
		keypairs, err = kc.GetKeyPairs()
		if err != nil {
			http.Error(w, fmt.Sprintf("error retrieving keypairs: %v", err), http.StatusInternalServerError)
			return
		}
	}

	if len(keypairs) == 0 {
		http.Error(w, "no keypairs found", http.StatusNotFound)
		return
	}

	var publicKeys [][]byte
	var creationTimes []time.Time
	var ttls []time.Duration
	for _, keypair := range keypairs {
		publicKeys = append(publicKeys, keypair.Public())
		creationTimes = append(creationTimes, keypair.CreationTime())
		ttls = append(ttls, keypair.TTL())
	}

	resp := types.PublicKeyResponse{
		PublicKeys:    publicKeys,
		CreationTimes: creationTimes,
		TTLs:          ttls,
		Config:        config,
	}
	att, err := s.attestPublicKeys(resp.PublicKeyHash())
	if err != nil {
		http.Error(w, fmt.Sprintf("error creating attestation: %v", err), http.StatusInternalServerError)
		return
	}
	resp.Attestation = att

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		return
	}
}

// attestPublicKeys returns an NSM attestation over the given /publicKeys
// content hash, serving repeated requests for the same content from the
// cache and collapsing concurrent misses into a single NSM call.
func (s *enclaveServer) attestPublicKeys(dataToAttest [32]byte) ([]byte, error) {
	// Fast path: cache hit.
	if att, ok := s.pubKeyAttestations.Get(dataToAttest); ok {
		return att, nil
	}
	v, err, _ := s.attestationGroup.Do(string(dataToAttest[:]), func() (any, error) {
		// Re-check the cache: a miss that arrives after a flight completes
		// leads a new flight even though the result was just cached.
		if att, ok := s.pubKeyAttestations.Get(dataToAttest); ok {
			return att, nil
		}
		att, err := s.attestor.CreateAttestation(dataToAttest[:])
		if err != nil {
			return nil, err
		}
		s.pubKeyAttestations.Set(dataToAttest, att, nil)
		return att, nil
	})
	if err != nil {
		return nil, err
	}
	return v.([]byte), nil
}

// handleMemory handles the GET /memory endpoint. It reports coarse enclave
// resource usage: memory rounded to the nearest megabyte and process and guest
// CPU time rounded to the nearest second. The granularity limits the resolution
// of resource-based side channels into the confidential workload.
func (s *enclaveServer) handleMemory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, fmt.Sprintf("method not allowed: %v", r.Method), http.StatusMethodNotAllowed)
		return
	}

	info := readMemInfo()
	status := readProcStatus()
	guestCPUBusySeconds, guestCPUTotalSeconds := readGuestCPUSeconds()
	resp := types.MemoryEstimateResponse{
		UsedMB:               bytesToMB(readRuntimeMemoryBytes()),
		RSSMB:                bytesToMB(status.rssBytes),
		TotalMB:              bytesToMB(info.totalBytes),
		AvailableMB:          bytesToMB(info.availableBytes),
		PeakRSSMB:            bytesToMB(status.peakRSSBytes),
		ProcessCPUSeconds:    readProcessCPUSeconds(),
		GuestCPUBusySeconds:  guestCPUBusySeconds,
		GuestCPUTotalSeconds: guestCPUTotalSeconds,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		return
	}
}

// notifyConfigUpdate passes all per-DON configs to the app if it supports config
// updates (e.g., to propagate each DON's signers, MasterPublicKey and threshold
// to the remote dispatcher). Must be called with configLock held.
func (s *enclaveServer) notifyConfigUpdate() {
	type configurable interface {
		OnConfigUpdate(*types.EnclaveConfigs)
	}
	if c, ok := s.app.(configurable); ok {
		c.OnConfigUpdate(s.configs.Clone())
	}
}

// handleSetConfig handles the /config endpoint.
// It sets the enclave configuration and returns an attestation of the current config.
func (s *enclaveServer) handleSetConfig(w http.ResponseWriter, r *http.Request) {
	s.configLock.Lock()
	defer s.configLock.Unlock()
	if r.Method != http.MethodPost {
		http.Error(w, fmt.Sprintf("method not allowed: %v", r.Method), http.StatusMethodNotAllowed)
		return
	}

	if s.configSet && !s.allowReconfig {
		http.Error(w, "config has already been set and cannot be changed", http.StatusConflict)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to read request body: %v", err), http.StatusBadRequest)
		return
	}

	var req types.ConfigRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, fmt.Sprintf("failed to parse config request: %v", err), http.StatusBadRequest)
		return
	}
	next := types.NewEnclaveConfigs()
	if len(req.Configs) > 0 {
		for donName, cfg := range req.Configs {
			if donName == "" {
				http.Error(w, "per-DON configs need a DON name", http.StatusBadRequest)
				return
			}
			if err := next.Set(donName, cfg); err != nil {
				http.Error(w, fmt.Sprintf("invalid config for DON %q: %v", donName, err), http.StatusBadRequest)
				return
			}
		}
	} else {
		var newConfig types.EnclaveConfig
		if err := json.Unmarshal(req.Config, &newConfig); err != nil { //nolint:staticcheck // legacy clients
			http.Error(w, fmt.Sprintf("failed to parse new config: %v", err), http.StatusBadRequest)
			return
		}
		_ = next.Set("", newConfig) // fresh set: cannot overlap
	}

	s.configs = next
	s.configSet = true

	s.notifyConfigUpdate()

	defaultDON, defaultConfig, _ := next.Default()

	resp := types.SetConfigResponse{
		Config:  defaultConfig,
		DONName: defaultDON,
	}
	if len(req.Configs) > 0 {
		resp.Configs = next.Snapshot()
	}
	att, err := s.attestor.CreateAttestation(resp.UserDataHash())
	if err != nil {
		http.Error(w, fmt.Sprintf("error creating attestation: %v", err), http.StatusInternalServerError)
		return
	}
	resp.Attestation = att

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		return
	}
}

// handleInjectSettings handles POST /settings. The host-side settings injector
// pushes runtime config + secrets here over vsock (it is deliberately NOT
// proxied to the external network by the host). It carries the ed25519 storage
// key the enclave uses to authenticate workflow-binary fetches plus endpoints
// and fetcher tunables; the app holds them in memory and rebuilds its storage
// fetcher. Nothing lands in the measured image, so values can change without
// re-measuring the enclave. The app validates the payload and may reject it,
// which leaves the enclave running but unconfigured.
func (s *enclaveServer) handleInjectSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, fmt.Sprintf("method not allowed: %v", r.Method), http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to read request body: %v", err), http.StatusBadRequest)
		return
	}

	if len(body) == 0 {
		http.Error(w, "settings request is empty", http.StatusBadRequest)
		return
	}

	// Settings are opaque at this layer: the raw JSON is handed to the app,
	// which owns its own schema and unmarshals only the fields it uses.
	type settingsReceiver interface {
		InjectSettings(json.RawMessage) error
	}
	c, ok := s.app.(settingsReceiver)
	if !ok {
		http.Error(w, "app does not accept settings", http.StatusNotImplemented)
		return
	}
	if err := c.InjectSettings(json.RawMessage(body)); err != nil {
		// A rejected payload leaves the app unconfigured, so it serves nothing
		// useful until a valid one arrives: log it here as well, since the only
		// other record is the host's own log of the failed POST.
		s.logger.Printf("settings injection rejected: %v", err)
		http.Error(w, fmt.Sprintf("injecting settings: %v", err), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleUpdateConfig handles PATCH on the /config endpoint. It accepts a config-update
// vote signed by a current signer; once F+1 unique current signers have voted for the
// same config, the enclave applies it.
func (s *enclaveServer) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	s.configLock.Lock()
	defer s.configLock.Unlock()

	if !s.configSet {
		http.Error(w, "config has not been initialized, cannot update", http.StatusConflict)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to read request body: %v", err), http.StatusBadRequest)
		return
	}

	var req types.UpdateConfigRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, fmt.Sprintf("failed to parse config update request: %v", err), http.StatusBadRequest)
		return
	}
	var newConfig types.EnclaveConfig
	if err := json.Unmarshal(req.Config, &newConfig); err != nil {
		http.Error(w, fmt.Sprintf("failed to parse proposed config: %v", err), http.StatusBadRequest)
		return
	}

	// Verify the vote was signed by a current signer.
	newHash := newConfig.Hash()
	prefixedHash := types.MakePeerIDSignatureDomainSeparatedPayload(util.GetConfidentialComputeConfigUpdatePrefix(), newHash[:])
	signer, err := s.verifier.VerifySignature(prefixedHash, req.Signature, s.configs.AllSigners())
	if err != nil {
		http.Error(w, fmt.Sprintf("config update signature verification failed: %v", err), http.StatusBadRequest)
		return
	}
	// Signers are disjoint across DONs, so the vote updates the signer's DON.
	donName, _ := s.configs.DONForSigner(signer)
	current, _ := s.configs.Get(donName)

	// If the proposed config already matches the current one there is nothing to
	// change; acknowledge it as applied without recording a vote or re-running the
	// config-update hook.
	currentHash := current.Hash()
	if newHash == currentHash {
		setConfigResp := types.SetConfigResponse{Config: current}
		att, err := s.attestor.CreateAttestation(setConfigResp.UserDataHash())
		if err != nil {
			http.Error(w, fmt.Sprintf("error creating attestation: %v", err), http.StatusInternalServerError)
			return
		}
		required := int(current.F) + 1
		resp := types.UpdateConfigResponse{
			Applied:          true,
			Config:           current,
			DONName:          donName,
			SignersCollected: required,
			SignersRequired:  required,
			Attestation:      att,
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			http.Error(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		}
		return
	}

	// Record the vote for this proposed config.
	voteID := configVoteID(donName, newHash)
	votes, ok := s.pendingConfigVotes.Get(voteID)
	if !ok {
		votes = configVotes{donName: donName, voters: make(map[[32]byte]struct{})}
	}
	votes.voters[sha256.Sum256(signer)] = struct{}{}
	s.pendingConfigVotes.Set(voteID, votes, nil)

	required := int(current.F) + 1
	resp := types.UpdateConfigResponse{
		Config:           newConfig,
		DONName:          donName,
		SignersCollected: len(votes.voters),
		SignersRequired:  required,
	}

	if len(votes.voters) < required {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			http.Error(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		}
		return
	}

	// Quorum reached: apply the new config and clear this DON's stale votes.
	// The votes are kept on failure, so a later vote retries the apply.
	next := s.configs.Clone()
	if err := next.Set(donName, newConfig); err != nil {
		http.Error(w, fmt.Sprintf("invalid config for DON %q: %v", donName, err), http.StatusBadRequest)
		return
	}
	s.configs = next
	for _, id := range s.pendingConfigVotes.Keys() {
		if v, ok := s.pendingConfigVotes.Get(id); ok && v.donName == donName {
			s.pendingConfigVotes.Delete(id)
		}
	}

	s.notifyConfigUpdate()

	resp.Applied = true
	setConfigResp := types.SetConfigResponse{Config: newConfig}
	att, err := s.attestor.CreateAttestation(setConfigResp.UserDataHash())
	if err != nil {
		http.Error(w, fmt.Sprintf("error creating attestation: %v", err), http.StatusInternalServerError)
		return
	}
	resp.Attestation = att

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		http.Error(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		return
	}
}

// handleExecute handles the /requests endpoint.
// It validates incoming signed compute requests, produces plaintext secrets from their encrypted decryption shares,
// and executes the requests inside the injected enclave application.
func (s *enclaveServer) handleExecute(w http.ResponseWriter, r *http.Request) {
	// Create a response emitter to collect metrics for the response payload.
	responseEmitter := NewResponseEmitter()
	startTime := time.Now()
	responseEmitter.Emit("request_started", map[string]any{
		"endpoint": "execute",
	})

	if r.Method != http.MethodPost {
		responseEmitter.WriteErrorResponse(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		responseEmitter.WriteErrorResponse(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	// s.configs is replaced on updates, never modified, so it can be shared.
	s.configLock.Lock()
	configs := s.configs
	s.configLock.Unlock()
	allSigners := configs.AllSigners()

	var reqs []types.SignedComputeRequest
	if err := json.Unmarshal(body, &reqs); err != nil {
		responseEmitter.WriteErrorResponse(w, "invalid json", http.StatusBadRequest)
		return
	}

	if len(reqs) == 0 {
		responseEmitter.WriteErrorResponse(w, "empty request batch", http.StatusBadRequest)
		return
	}

	// Validate each request signature & hash.
	sigVerifyStart := time.Now()
	signerSet := make(map[[32]byte]struct{})
	var donName string
	hash := reqs[0].Hash()
	for i, req := range reqs {
		reqHash := req.Hash()
		if !bytes.Equal(hash[:], reqHash[:]) {
			responseEmitter.WriteErrorResponse(w, fmt.Sprintf("request hash mismatch for request %d: have %x, want %x", i, reqHash, hash), http.StatusBadRequest)
			return
		}
		prefixedRequestHash := types.MakePeerIDSignatureDomainSeparatedPayload(util.GetConfidentialComputePayloadPrefix(), reqHash[:])

		signer, err := s.verifier.VerifySignature(prefixedRequestHash[:], req.Signature, allSigners)
		if err != nil {
			responseEmitter.WriteErrorResponse(w, fmt.Sprintf("signature verification failed for request %d: %v", i, err), http.StatusBadRequest)
			return
		}
		signerDON, _ := configs.DONForSigner(signer)
		if i == 0 {
			donName = signerDON
		} else if signerDON != donName {
			responseEmitter.WriteErrorResponse(w, fmt.Sprintf("request %d is signed by DON %q, batch is from DON %q", i, signerDON, donName), http.StatusBadRequest)
			return
		}
		signerSet[sha256.Sum256(signer)] = struct{}{}
	}
	config, _ := configs.Get(donName)
	responseEmitter.Emit("signature_verification_completed", map[string]any{
		"duration_seconds": time.Since(sigVerifyStart).Seconds(),
		"num_signatures":   len(reqs),
	})

	// Need F+1 requests by unique signers to process the batch.
	if len(signerSet) < int(config.F)+1 {
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("not enough requests by unique signers to reach quorum, got %d, need %d", len(signerSet), int(config.F)+1), http.StatusBadRequest)
		return
	}

	// Prevent multiple concurrent requests with the same hash from being processed, which could cause replay attacks and double execution.
	s.reqsLock.RLock()
	if _, exists := s.inProgressReqs.Get(hash); exists {
		s.reqsLock.RUnlock()
		responseEmitter.WriteErrorResponse(w, "request is already being processed", http.StatusConflict)
		return
	}
	s.reqsLock.RUnlock()

	// Mark this request hash as in-progress to prevent concurrent processing of the same request.
	// Free the request hash from the in-progress cache when the request is done processing, even if there are errors, to allow retries.
	s.reqsLock.Lock()
	s.inProgressReqs.Set(hash, struct{}{}, nil)
	s.reqsLock.Unlock()
	defer func() {
		s.reqsLock.Lock()
		s.inProgressReqs.Delete(hash)
		s.reqsLock.Unlock()
	}()

	// Check if this request hash has already been executed to prevent replay attacks.
	s.reqsLock.RLock()
	if _, exists := s.executedReqs.Get(hash); exists {
		s.reqsLock.RUnlock()
		responseEmitter.WriteErrorResponse(w, "replay detected: request hash has already been executed", http.StatusConflict)
		return
	}
	s.reqsLock.RUnlock()

	// All requests are valid at this point, use the first request for processing.
	req := reqs[0]

	// Now that we have the request, add request_id to metrics.
	responseEmitter.Emit("request_id", map[string]any{
		"request_id": fmt.Sprintf("%x", req.RequestID),
	})

	if len(req.Ciphertexts) != len(req.CiphertextNames) {
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("number of ciphertexts (%d) does not match number of ciphertext names (%d)", len(req.Ciphertexts), len(req.CiphertextNames)), http.StatusBadRequest)
		return
	}

	if len(req.AppID) == 0 {
		responseEmitter.WriteErrorResponse(w, "missing AppID in request", http.StatusBadRequest)
		return
	}

	if len(req.Version) == 0 {
		responseEmitter.WriteErrorResponse(w, "missing Version in request", http.StatusBadRequest)
		return
	}

	// Retrieve the corresponding ephemeral keypair for this request.
	keypair, err := s.keychainForDON(donName).GetKeyPair(req.EnclaveEphemeralPublicKey)
	if err != nil {
		responseEmitter.Emit("keypair_not_found", map[string]any{
			"error": err.Error(),
		})
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("failed to retrieve keypair for request: %v", err), http.StatusBadRequest)
		return
	}

	sharesCombineStart := time.Now()
	var secretsMap map[string][]byte
	var lastErr error
	// Prefer the vault public key carried in the (signed, Hash()-covered) request: it
	// matches the DKG instance that produced these shares, so a vault reshare needs no
	// enclave config/infra update. Fall back to the enclave's configured MasterPublicKey
	// when the request does not carry one (older hosts or the plugin gate is off).
	masterPublicKey := config.MasterPublicKey
	if len(req.MasterPublicKey) > 0 {
		masterPublicKey = req.MasterPublicKey
		s.logger.Printf("[debug] using vault public key from request for TDH2 aggregation")
	}
	for nodeIdx, nodeReq := range reqs {
		nodeSecrets := make(map[string][]byte, len(req.Ciphertexts))
		success := true
		// EncryptedDecryptionKeyShares is not covered by ComputeRequest.Hash(), so a
		// signed request can carry a shares slice shorter than reqs[0].Ciphertexts.
		// Guard against indexing out of range and skip such nodes.
		if len(nodeReq.EncryptedDecryptionKeyShares) != len(req.Ciphertexts) {
			lastErr = fmt.Errorf("node %d has %d sets of encrypted decryption key shares, expected %d", nodeIdx, len(nodeReq.EncryptedDecryptionKeyShares), len(req.Ciphertexts))
			s.logger.Printf("%v", lastErr)
			continue
		}
		for i, ciphertext := range req.Ciphertexts {
			encryptedShares := nodeReq.EncryptedDecryptionKeyShares[i]
			var decryptedShares [][]byte

			for _, encryptedShare := range encryptedShares {
				decryptedShare, err := keypair.Decrypt(encryptedShare)
				if err != nil {
					continue
				}
				decryptedShares = append(decryptedShares, decryptedShare)
			}

			secret, err := s.combiner.AggregateShares(ciphertext, decryptedShares, masterPublicKey, int(config.T))
			if err != nil {
				lastErr = err
				s.logger.Printf("shares from node %d failed aggregation for ciphertext %d: %v", nodeIdx, i, err)
				success = false
				break
			}
			nodeSecrets[req.CiphertextNames[i]] = secret
		}
		if success {
			secretsMap = nodeSecrets
			break
		}
	}
	if secretsMap == nil {
		responseEmitter.Emit("share_aggregation_failed", map[string]any{
			"error": lastErr.Error(),
		})
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("no node's shares produced valid decryption: %v", lastErr), http.StatusInternalServerError)
		return
	}
	responseEmitter.Emit("shares_combining_completed", map[string]any{
		"duration_seconds": time.Since(sharesCombineStart).Seconds(),
		"num_ciphertexts":  len(req.Ciphertexts),
	})

	appExecStart := time.Now()
	// Forward the full F+1 signed batch to the app; confidential-workflows relays it
	// to the relay DON as the authorization for any secrets requests.
	execResp, execErr := s.app.Execute(req.RequestID, req.AppID, req.PublicData, secretsMap, responseEmitter, types.ExecutionAuth{CapRegDONName: donName, SignedRequests: reqs})
	responseEmitter.Emit("app_execution_completed", map[string]any{
		"duration_seconds": time.Since(appExecStart).Seconds(),
	})
	if execErr != nil {
		responseEmitter.Emit("app_execution_failed", map[string]any{
			"error": execErr,
		})
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("error executing enclave app request: %v", execErr), http.StatusInternalServerError)
		return
	}

	// Emit request_completed before building the response. The outcome attribute
	// lets success and error share one request_completed metric.
	responseEmitter.Emit("request_completed", map[string]any{
		"endpoint":         "execute",
		"outcome":          "success",
		"duration_seconds": time.Since(startTime).Seconds(),
	})

	resp := types.ExecuteResponse{
		RequestID:            req.RequestID,
		ApplicationRequestID: req.ApplicationRequestID,
		RequestHash:          hash,
		Config:               config,
		Output:               execResp,
	}
	att, err := s.attestor.CreateAttestation(resp.UserDataHash(req.Version))
	if err != nil {
		responseEmitter.Emit("attestation_creation_failed", map[string]any{
			"endpoint": "execute",
			"error":    err.Error(),
		})
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("error creating attestation: %v", err), http.StatusInternalServerError)
		return
	}
	resp.Metrics, resp.MetricEvents = responseEmitter.Snapshot()
	resp.Attestation = att

	respBytes, err := json.Marshal(resp)
	if err != nil {
		responseEmitter.WriteErrorResponse(w, fmt.Sprintf("error encoding response: %v", err), http.StatusInternalServerError)
		return
	}

	// Record successful executions so identical signed requests can be rejected as replays.
	s.reqsLock.Lock()
	s.executedReqs.Set(hash, struct{}{}, nil)
	s.reqsLock.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(respBytes)
}
