package operator

import (
	"fmt"
	"testing"

	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// A bulk resign or reshare request names one deployment. When its messages name different
// enabled deployments, the operator refuses the whole batch before it queries the node, checks
// the owner, creates an instance or decrypts anything.

// committeeThreshold is the threshold of a committee of n operators.
func committeeThreshold(t *testing.T, n int) uint64 {
	t.Helper()
	thr, err := spec.ThresholdForCluster(make([]*spec.Operator, n))
	require.NoError(t, err)
	return thr
}

// resignForCommittee is a resign message for a committee of n operators led by this operator,
// whose own proof carries a real BLS share encrypted to it and signed by its own key.
func (e *ingressEnv) resignForCommittee(t *testing.T, d deployment, n int) *wire.ResignMessage {
	t.Helper()
	require.LessOrEqual(t, n-1, len(e.foreign))
	share := &bls.SecretKey{}
	share.SetByCSPRNG()
	enc, err := spec_crypto.Encrypt(&e.opKey.PublicKey, []byte(share.SerializeToHexStr()))
	require.NoError(t, err)
	validatorPK := blsSharePubKey(t)
	ops := append([]*spec.Operator{e.self()}, e.foreign[:n-1]...)
	proofs := make([]*spec.SignedProof, 0, n)
	for i := range ops {
		if i == 0 {
			proofs = append(proofs, e.signProof(t, &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: enc, SharePubKey: share.GetPublicKey().Serialize(), Owner: contractOwner}))
			continue
		}
		p := &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: bytesRepeat(0x01, 256), SharePubKey: blsSharePubKey(t), Owner: contractOwner}
		proofs = append(proofs, &spec.SignedProof{Proof: p, Signature: bytesRepeat(0x00, 256)})
	}
	return &wire.ResignMessage{
		Operators: ops,
		Resign: &spec.Resign{
			ValidatorPubKey:       validatorPK,
			Fork:                  d.fork,
			WithdrawalCredentials: eth1Creds(),
			Owner:                 contractOwner,
			Nonce:                 1,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               d.chainID,
			ContractAddress:       d.contract,
		},
		Proofs: proofs,
	}
}

// reshareForCommittee moves a committee of n operators led by this operator to n operators
// without it, so the next private step after the ingress checks is decrypting its share.
func (e *ingressEnv) reshareForCommittee(t *testing.T, d deployment, n int) *wire.ReshareMessage {
	t.Helper()
	require.LessOrEqual(t, n, len(e.foreign))
	validatorPK := blsSharePubKey(t)
	oldOps := append([]*spec.Operator{e.self()}, e.foreign[:n-1]...)
	proofs := make([]*spec.SignedProof, 0, n)
	for i := range oldOps {
		p := &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: bytesRepeat(0x01, 256), SharePubKey: blsSharePubKey(t), Owner: contractOwner}
		if i == 0 {
			proofs = append(proofs, e.signProof(t, p))
			continue
		}
		proofs = append(proofs, &spec.SignedProof{Proof: p, Signature: bytesRepeat(0x00, 256)})
	}
	thr := committeeThreshold(t, n)
	return &wire.ReshareMessage{
		Reshare: &spec.Reshare{
			ValidatorPubKey:       validatorPK,
			OldOperators:          oldOps,
			NewOperators:          e.foreign[:n],
			OldT:                  thr,
			NewT:                  thr,
			Fork:                  d.fork,
			WithdrawalCredentials: eth1Creds(),
			Owner:                 contractOwner,
			Nonce:                 1,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               d.chainID,
			ContractAddress:       d.contract,
		},
		Proofs: proofs,
	}
}

// batchShape lists the deployment of each message of a batch.
type batchShape struct {
	name   string
	layout []deployment
}

// mixedBatchShapes are batches that name both enabled deployments: two messages in either
// order, and four messages with the odd deployment at every position.
func mixedBatchShapes() []batchShape {
	shapes := []batchShape{
		{"hoodi_then_stage", []deployment{hoodiDeployment, stageDeployment}},
		{"stage_then_hoodi", []deployment{stageDeployment, hoodiDeployment}},
	}
	for _, pair := range []struct {
		name      string
		base, odd deployment
	}{{"stage_among_hoodi", hoodiDeployment, stageDeployment}, {"hoodi_among_stage", stageDeployment, hoodiDeployment}} {
		for pos := 0; pos < 4; pos++ {
			layout := []deployment{pair.base, pair.base, pair.base, pair.base}
			layout[pos] = pair.odd
			shapes = append(shapes, batchShape{fmt.Sprintf("%s_at_%d", pair.name, pos), layout})
		}
	}
	return shapes
}

func uniform(d deployment, size int) []deployment {
	out := make([]deployment, size)
	for i := range out {
		out[i] = d
	}
	return out
}

type batchEndpoint struct {
	name string
	call func(t *testing.T, e *ingressEnv, layout []deployment, n int) error
}

var batchEndpoints = []batchEndpoint{
	{"resign", func(t *testing.T, e *ingressEnv, layout []deployment, n int) error {
		msgs := make([]*wire.ResignMessage, 0, len(layout))
		for _, d := range layout {
			msgs = append(msgs, e.resignForCommittee(t, d, n))
		}
		_, err := e.callResign(t, msgs, contractOwnerSig, e.version)
		return err
	}},
	{"reshare", func(t *testing.T, e *ingressEnv, layout []deployment, n int) error {
		msgs := make([]*wire.ReshareMessage, 0, len(layout))
		for _, d := range layout {
			msgs = append(msgs, e.reshareForCommittee(t, d, n))
		}
		_, err := e.callReshare(t, msgs, contractOwnerSig, e.version)
		return err
	}},
}

// requireSameDeploymentBatchReachesKey is the control: a batch of the same size for one enabled
// deployment gets past every ingress check to the operator's private key.
func requireSameDeploymentBatchReachesKey(t *testing.T, e *ingressEnv, ep batchEndpoint, size, n int, when string) {
	t.Helper()
	for _, d := range []deployment{hoodiDeployment, stageDeployment} {
		require.Panics(t, func() { _ = ep.call(t, e, uniform(d, size), n) }, "control %s: a batch for one deployment must reach the operator's key", when)
	}
}

func TestIngressRefusesBatchMixingDeployments(t *testing.T) {
	for _, ep := range batchEndpoints {
		for _, n := range []int{4, 7} {
			for _, shape := range mixedBatchShapes() {
				t.Run(fmt.Sprintf("%s/n_%d/%s", ep.name, n, shape.name), func(t *testing.T) {
					e := newIngressEnv(t, false, nil)
					requireSameDeploymentBatchReachesKey(t, e, ep, len(shape.layout), n, "before")
					controlChainCalls, controlCodeAt := *e.chainCalls, len(*e.codeAt)

					var err error
					require.NotPanics(t, func() { err = ep.call(t, e, shape.layout, n) }, "a mixed batch must not reach the operator's key")
					require.ErrorIs(t, err, ErrBatchMixesDeployments)
					require.NotErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)
					require.Zero(t, e.instances())
					require.Equal(t, controlChainCalls, *e.chainCalls, "the node is not queried for a mixed batch")
					require.Len(t, *e.codeAt, controlCodeAt, "owner authorisation does not start for a mixed batch")

					requireSameDeploymentBatchReachesKey(t, e, ep, len(shape.layout), n, "after")
				})
			}
		}
	}
}

// A mixed batch is refused even when the operator holds its key: no instance is created and
// the response carries no ceremony data.
func TestMixedBatchCreatesNoInstanceWithKey(t *testing.T) {
	for _, ep := range batchEndpoints {
		for _, n := range []int{4, 7} {
			t.Run(fmt.Sprintf("%s/n_%d", ep.name, n), func(t *testing.T) {
				e := newIngressEnv(t, true, nil)
				for _, shape := range mixedBatchShapes() {
					err := ep.call(t, e, shape.layout, n)
					require.ErrorIs(t, err, ErrBatchMixesDeployments, shape.name)
					require.Zero(t, e.instances(), shape.name)
					require.Zero(t, *e.chainCalls, shape.name)
					require.Empty(t, *e.codeAt, shape.name)
				}
			})
		}
	}
}
