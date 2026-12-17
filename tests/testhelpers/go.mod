// This module is intended to be imported by external repositories that need to
// launch local enclaves in their E2E tests. Keep its dependency set to the root
// module plus testify so it stays cheap to consume.
module github.com/smartcontractkit/chainlink-confidential-compute/tests/testhelpers

go 1.27.5

// The root module is required at a real pseudo-version, not v0.0.0, so that
// external repositories can consume this module without adding their own
// replace directive. The replace below only applies to in-repo builds.
require (
	github.com/smartcontractkit/chainlink-confidential-compute v0.0.0-20260810193839-ed12934f0671
	github.com/stretchr/testify v1.12.1
)

require (
	github.com/doyensec/safeurl v0.2.4 // indirect
	github.com/fxamacker/cbor/v2 v2.9.0 // indirect
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/hf/nsm v0.0.0-20220930140112-cd181bd646b9 // indirect
	github.com/mdlayher/socket v0.4.1 // indirect
	github.com/mdlayher/vsock v1.2.1 // indirect
	github.com/smartcontractkit/tdh2/go/tdh2 v0.0.0-20251120172354-e8ec0386b06c // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
)

replace github.com/smartcontractkit/chainlink-confidential-compute => ../../
