package main

import (
	"bytes"
	"slices"

	"github.com/smartcontractkit/chainlink-confidential-compute/types"
)

// configMirror is the host's copy of the enclave's per-DON configs, learned
// from enclave responses. It needs no DON names: a signer belongs to exactly
// one config. The enclave re-checks everything, so a stale mirror only costs
// liveness until the next response for that DON corrects it.
// A mirror is never modified, so readers can share it without copying.
type configMirror struct {
	configs []types.EnclaveConfig
}

// with returns a mirror that adds cfg and drops stored configs that share a
// signer with it: those predate cfg, e.g. a node that moved between shards.
func (m *configMirror) with(cfg types.EnclaveConfig) *configMirror {
	out := &configMirror{configs: make([]types.EnclaveConfig, 0, len(m.configs)+1)}
	for _, old := range m.configs {
		if !slices.ContainsFunc(cfg.Signers, func(s []byte) bool { return containsSigner(old, s) }) {
			out.configs = append(out.configs, old)
		}
	}
	out.configs = append(out.configs, cfg.Copy())
	return out
}

// lookup returns the config that contains signer. Callers must not modify it.
func (m *configMirror) lookup(signer []byte) (types.EnclaveConfig, bool) {
	for _, cfg := range m.configs {
		if containsSigner(cfg, signer) {
			return cfg, true
		}
	}
	return types.EnclaveConfig{}, false
}

func (m *configMirror) allSigners() [][]byte {
	var signers [][]byte
	for _, cfg := range m.configs {
		signers = append(signers, cfg.Signers...)
	}
	return signers
}

func (m *configMirror) len() int { return len(m.configs) }

func containsSigner(cfg types.EnclaveConfig, signer []byte) bool {
	return slices.ContainsFunc(cfg.Signers, func(s []byte) bool { return bytes.Equal(s, signer) })
}
