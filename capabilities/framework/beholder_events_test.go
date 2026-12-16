package framework

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/smartcontractkit/chainlink-common/pkg/capabilities"
)

func TestCreInfoFromMeta(t *testing.T) {
	t.Parallel()

	meta := capabilities.RequestMetadata{
		WorkflowDonID:                 17,
		WorkflowRegistryAddress:       "0xaE55",
		WorkflowRegistryChainSelector: "16015286601757825753",
		EngineVersion:                 "2.0.0",
	}
	ec := eventContext{shardIndex: 1, donN: 7, donF: 2}

	got := creInfoFromMeta(meta, ec)

	assert.Equal(t, int32(17), got.DonID)
	assert.Equal(t, int32(17), got.WorkflowDonID)
	assert.Equal(t, int32(7), got.DonN)
	assert.Equal(t, int32(2), got.DonF)
	assert.Equal(t, uint32(1), got.ShardIndex)
	assert.Equal(t, "0xaE55", got.WorkflowRegistryAddress)
	assert.Equal(t, "16015286601757825753", got.WorkflowRegistryChain)
	assert.Equal(t, "2.0.0", got.EngineVersion)
}
