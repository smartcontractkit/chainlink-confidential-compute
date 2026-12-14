package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-confidential-compute/types"
	"github.com/smartcontractkit/chainlink-confidential-compute/util"
	"github.com/smartcontractkit/chainlink-evm/gethwrappers/workflow/generated/capabilities_registry_wrapper_v2"
)

const reconcileTimeout = 30 * time.Second

type CapabilitiesRegistry interface {
	GetDON(opts *bind.CallOpts, donId uint32) (capabilities_registry_wrapper_v2.CapabilitiesRegistryDONInfo, error)
}

// the `configTracker` checks for updates on the assigned DONs' membership in the on-chain `CapabilitiesRegistry` contract.
// When the enclave has no config, it sets the config of every DON at once; the enclave accepts that only once,
// and later membership changes are applied by node votes.
type configTracker struct {
	capabilitiesRegistry   CapabilitiesRegistry
	logger                 logger.Logger
	donIDs                 []uint32
	hostPort               string
	configPort             string
	refreshInterval        time.Duration
	initialT               uint32
	initialMasterPublicKey []byte
	requireBFTQuorum       bool
}

func NewConfigTracker(
	capabilitiesRegistry CapabilitiesRegistry,
	logger logger.Logger,
	donIDs []uint32,
	hostPort, configPort string,
	refreshInterval time.Duration,
	initialT uint32,
	initialMasterPublicKey []byte,
	requireBFTQuorum bool,
) *configTracker {
	return &configTracker{
		capabilitiesRegistry:   capabilitiesRegistry,
		logger:                 logger,
		donIDs:                 donIDs,
		hostPort:               hostPort,
		configPort:             configPort,
		refreshInterval:        refreshInterval,
		initialT:               initialT,
		initialMasterPublicKey: initialMasterPublicKey,
		requireBFTQuorum:       requireBFTQuorum,
	}
}

func (ct *configTracker) Start(ctx context.Context) {
	ct.logger.Info("Starting periodic checks for DON configuration updates...")
	for {
		checkCtx, cancel := context.WithTimeout(ctx, reconcileTimeout)
		_, err := ct.checkUpdates(checkCtx, ct.logger, ct.capabilitiesRegistry, ct.donIDs, ct.hostPort, ct.configPort)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			ct.logger.Errorf("Error checking updates: %v", err)
		}

		timer := time.NewTimer(ct.refreshInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// donState is a DON's on-chain membership and the enclave's config for it.
type donState struct {
	id      uint32
	name    string   // CapReg DON name, e.g. "workflow_1_zone-a_shard-1"
	signers [][]byte // sorted node P2P IDs
	f       uint32
	current types.EnclaveConfig
	missing bool // the enclave has no config for this DON (503)
}

func (d donState) matches() bool {
	return d.current.F == d.f && slices.EqualFunc(sortedSigners(d.current.Signers), d.signers, bytes.Equal)
}

// checkUpdates compares every DON's membership with the enclave's config for it,
// and sets the configs of all DONs when any differs. It returns true when the
// enclave is configured, including when another writer wins the initial
// configuration race.
func (ct *configTracker) checkUpdates(ctx context.Context, lggr logger.Logger, reg CapabilitiesRegistry, donIDs []uint32, hostPort, configPort string) (bool, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	dons := make([]donState, 0, len(donIDs))
	donIDByName := make(map[string]uint32, len(donIDs))
	for _, donID := range donIDs {
		d, err := readDON(ctx, lggr, reg, donID)
		if err != nil {
			return false, err
		}
		if other, ok := donIDByName[d.name]; ok {
			return false, fmt.Errorf("DONs %d and %d have the same name %q", other, donID, d.name)
		}
		donIDByName[d.name] = donID
		d.current, d.missing, err = fetchEnclaveConfig(ctx, lggr, client, hostPort, d.name)
		if err != nil {
			return false, fmt.Errorf("DON %q: %w", d.name, err)
		}
		dons = append(dons, d)
	}

	allMatch := true
	for _, d := range dons {
		ct.checkQuorum(lggr, d)
		if d.matches() {
			lggr.Infof("DON %q: signers and F match the enclave config", d.name)
			continue
		}
		allMatch = false
		lggr.Infof("DON %q: enclave config differs (missing=%t, enclave signers=%d F=%d, DON signers=%d F=%d)",
			d.name, d.missing, len(d.current.Signers), d.current.F, len(d.signers), d.f)
	}
	if allMatch {
		return true, nil
	}

	req := types.ConfigRequest{Configs: make(map[string]types.EnclaveConfig, len(dons))}
	for _, d := range dons {
		req.Configs[d.name] = ct.desiredConfig(d)
	}
	// An enclave without per-DON configs sets only the legacy config: shard 0's,
	// which is what it serves today.
	legacy, err := json.Marshal(req.Configs[legacyDON(dons).name])
	if err != nil {
		return false, fmt.Errorf("failed to marshal enclave config: %w", err)
	}
	req.Config = legacy //nolint:staticcheck // read by enclaves without per-DON configs

	alreadySet, err := postConfig(ctx, client, configPort, req)
	if err != nil {
		return false, fmt.Errorf("failed to update enclave config: %w", err)
	}
	if alreadySet {
		// The enclave accepts configs once; membership changes are applied by node votes.
		// A DON without any config was added after the enclave was configured.
		for _, d := range dons {
			if d.missing {
				lggr.Errorf("Enclave has no config for DON %q (ID %d); DONs added after the enclave was configured need an enclave restart", d.name, d.id)
			}
		}
		lggr.Info("Enclave config is already set; no update applied")
		return true, nil
	}
	lggr.Infof("Successfully set enclave configs for DONs %v", slices.Sorted(maps.Keys(req.Configs)))
	return true, nil
}

func readDON(ctx context.Context, lggr logger.Logger, reg CapabilitiesRegistry, donID uint32) (donState, error) {
	lggr.Infof("Fetching DON with ID: %d", donID)
	don, err := reg.GetDON(&bind.CallOpts{Context: ctx}, donID)
	if err != nil {
		return donState{}, fmt.Errorf("failed to get DON %d: %w", donID, err)
	}
	lggr.Infof("DON %d (%q) fetched successfully. NodeP2PIds count: %d", donID, don.Name, len(don.NodeP2PIds))
	for i, nodeID := range don.NodeP2PIds {
		lggr.Infof("DON %q Node %d: %x", don.Name, i, nodeID)
	}
	if don.Name == "" {
		return donState{}, fmt.Errorf("DON %d has no name", donID)
	}
	if don.F == 0 {
		return donState{}, fmt.Errorf("DON %q F value is 0, which indicates a misconfigured DON - skipping update", don.Name)
	}
	signers := make([][]byte, len(don.NodeP2PIds))
	for i, nodeID := range don.NodeP2PIds {
		signers[i] = nodeID[:]
	}
	return donState{id: donID, name: don.Name, signers: sortedSigners(signers), f: uint32(don.F)}, nil
}

// fetchEnclaveConfig returns the enclave's config for DON donName; missing is
// true when the enclave has none (503).
func fetchEnclaveConfig(ctx context.Context, lggr logger.Logger, client *http.Client, hostPort, donName string) (cfg types.EnclaveConfig, missing bool, err error) {
	endpoint := localhostPrefix + ":" + hostPort + types.PublicKeyPath + "?" + url.Values{types.SignerSetQueryParam: {donName}}.Encode()
	lggr.Infof("Fetching enclave config from: %s", endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return cfg, false, fmt.Errorf("failed to create enclave config request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return cfg, false, fmt.Errorf("failed to fetch enclave config: %w", err)
	}
	defer util.SafeClose(resp)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusServiceUnavailable:
		// The enclave serves 503 on /publicKeys until it has a config for the DON.
		lggr.Infof("Enclave has no config for DON %q (503)", donName)
		return cfg, true, nil
	default:
		return cfg, false, fmt.Errorf("enclave config endpoint returned non-200 status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, types.MaxEnclaveResponseBodyBytes+1))
	if err != nil {
		return cfg, false, fmt.Errorf("failed to read response body: %w", err)
	}
	if int64(len(body)) > types.MaxEnclaveResponseBodyBytes {
		return cfg, false, fmt.Errorf("enclave config response body exceeds limit %d bytes", types.MaxEnclaveResponseBodyBytes)
	}
	var out types.PublicKeyResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return cfg, false, fmt.Errorf("failed to unmarshal enclave response (status %d, body: %s): %w", resp.StatusCode, string(body), err)
	}
	lggr.Infof("Current enclave config for DON %q - Signers count: %d, PublicKey: %s, T: %d, F: %d",
		donName, len(out.Config.Signers), out.Config.MasterPublicKey, out.Config.T, out.Config.F)
	for i, signer := range out.Config.Signers {
		lggr.Infof("Current Signer %d: %x", i, signer)
	}
	return out.Config, false, nil
}

// checkQuorum validates the DON membership can reach the configured quorum. The
// host enforces the threshold; here we surface a misconfiguration early. With
// --require-bft-quorum the batch quorum is 2f+1, otherwise f+1.
func (ct *configTracker) checkQuorum(lggr logger.Logger, d donState) {
	requiredSignatures := d.f + 1
	if ct.requireBFTQuorum {
		requiredSignatures = 2*d.f + 1
	}
	lggr.Infof("DON %q quorum mode: requireBFTQuorum=%t, F=%d, requiredSignatures=%d, signers=%d",
		d.name, ct.requireBFTQuorum, d.f, requiredSignatures, len(d.signers))
	if uint32(len(d.signers)) < requiredSignatures {
		lggr.Errorf("DON %q has %d signers but the configured quorum needs %d; requests will time out until membership grows",
			d.name, len(d.signers), requiredSignatures)
	}
}

// desiredConfig is the DON's membership, keeping the enclave's T and master
// public key when it has them.
func (ct *configTracker) desiredConfig(d donState) types.EnclaveConfig {
	t := d.current.T
	if t == 0 {
		t = ct.initialT
	}
	masterPublicKey := d.current.MasterPublicKey
	if len(masterPublicKey) == 0 {
		masterPublicKey = ct.initialMasterPublicKey
	}
	return types.EnclaveConfig{
		Signers:         d.signers,
		MasterPublicKey: masterPublicKey,
		T:               t,
		F:               d.f,
	}
}

// legacyDON returns the shard-0 DON, or the first DON if there is no single one.
func legacyDON(dons []donState) donState {
	var shard0 []donState
	for _, d := range dons {
		if _, shard := types.ParseCapRegDONName(d.name); shard == 0 {
			shard0 = append(shard0, d)
		}
	}
	if len(shard0) == 1 {
		return shard0[0]
	}
	return dons[0]
}

func sortedSigners(signers [][]byte) [][]byte {
	out := slices.Clone(signers)
	slices.SortFunc(out, bytes.Compare)
	return out
}

func postConfig(ctx context.Context, client *http.Client, configPort string, configReq types.ConfigRequest) (bool, error) {
	payload, err := json.Marshal(configReq)
	if err != nil {
		return false, fmt.Errorf("failed to marshal config request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, localhostPrefix+":"+configPort+types.SetConfigPath, bytes.NewReader(payload))
	if err != nil {
		return false, fmt.Errorf("failed to create config request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("failed to send config request: %w", err)
	}
	defer util.SafeClose(resp)
	if resp.StatusCode == http.StatusConflict {
		return true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("config request failed with status %d", resp.StatusCode)
	}

	return false, nil
}
