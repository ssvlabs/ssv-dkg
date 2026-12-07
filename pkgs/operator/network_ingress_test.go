package operator

// Tests of what an operator checks before it does any private work for a ceremony request.
//
// The invariants under test: on init, resign and reshare an operator refuses a message whose
// fork version, chain ID and contract are not together one enabled deployment, before it
// creates an instance or decrypts anything; on resign and reshare it also refuses when its own
// Ethereum node reports another chain or fails; and every instance stays bound to the
// deployment it was created for.
//
// A switch built without an RSA private key turns any use of the key (signing, or decrypting
// a share) into a panic. "Did not panic" therefore shows that no private work was attempted,
// and a control that does panic shows the request would otherwise have reached it.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/go-chi/chi/v5"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/eip1271"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// The deployment fields of the Hoodi network, written independently of the table: the Hoodi
// genesis fork version, the Hoodi chain ID and the SSV contracts of the two Hoodi deployments.
var (
	testFork      = [4]byte{0x10, 0x00, 0x09, 0x10}
	testChainID   = uint64(560048)
	testContract  = [20]byte(common.HexToAddress("0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"))
	stageContract = [20]byte(common.HexToAddress("0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8"))

	mainnetContract = [20]byte(common.HexToAddress("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1"))
	holeskyFork     = [4]byte{0x01, 0x01, 0x70, 0x00}

	ingressSeed = int64(65537)
)

type deployment struct {
	fork     [4]byte
	chainID  uint64
	contract [20]byte
}

var (
	hoodiDeployment = deployment{testFork, testChainID, testContract}
	stageDeployment = deployment{testFork, testChainID, stageContract}
)

// refusedDeployments lists triples that are not one enabled deployment: the mainnet entry the
// table knows but does not enable, fields taken from different entries, zero fields, other
// networks, and single-bit changes of the enabled triples drawn with a fixed seed.
func refusedDeployments() []struct {
	name string
	d    deployment
} {
	out := []struct {
		name string
		d    deployment
	}{
		{"mainnet", deployment{[4]byte{}, 1, mainnetContract}},
		{"zero", deployment{}},
		{"hoodi_fork_mainnet_chain", deployment{testFork, 1, testContract}},
		{"mainnet_fork_hoodi_chain", deployment{[4]byte{}, testChainID, testContract}},
		{"hoodi_fork_chain_mainnet_contract", deployment{testFork, testChainID, mainnetContract}},
		{"hoodi_fork_chain_zero_contract", deployment{testFork, testChainID, [20]byte{}}},
		{"hoodi_fork_contract_zero_chain", deployment{testFork, 0, stageContract}},
		{"holesky_fork", deployment{holeskyFork, 17000, testContract}},
		{"holesky_fork_hoodi_chain", deployment{holeskyFork, testChainID, stageContract}},
		{"hoodi_chain_plus_one", deployment{testFork, testChainID + 1, testContract}},
	}
	rng := rand.New(rand.NewSource(ingressSeed)) //nolint:gosec // fixed seed for reproducible cases
	const bits = 4*8 + 64 + 20*8
	for _, base := range []struct {
		name string
		d    deployment
	}{{"hoodi", hoodiDeployment}, {"hoodi-stage", stageDeployment}} {
		for i := 0; i < 6; i++ {
			bit := rng.Intn(bits)
			p := base.d
			switch {
			case bit < 32:
				p.fork[bit/8] ^= 1 << (bit % 8)
			case bit < 96:
				p.chainID ^= 1 << (bit - 32)
			default:
				b := bit - 96
				p.contract[b/8] ^= 1 << (b % 8)
			}
			out = append(out, struct {
				name string
				d    deployment
			}{fmt.Sprintf("%s_bit_%d", base.name, bit), p})
		}
	}
	return out
}

// ingressClient is the eth stub plus a count of chain ID queries and a record of every owner
// whose account code is queried, which happens only once owner authorisation starts.
type ingressClient struct {
	*stubs.Client
	chainCalls *int
	codeAt     *[]common.Address
}

func (c *ingressClient) ChainID(ctx context.Context) (*big.Int, error) {
	*c.chainCalls++
	return c.Client.ChainID(ctx)
}

func (c *ingressClient) CodeAt(ctx context.Context, addr common.Address, block *big.Int) ([]byte, error) {
	*c.codeAt = append(*c.codeAt, addr)
	return c.Client.CodeAt(ctx, addr, block)
}

// approvingNode is a node on the Hoodi chain where contractOwner is a contract that approves
// any signature.
func approvingNode() *stubs.Client {
	return &stubs.Client{
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) {
			ret := make([]byte, 32)
			copy(ret[:4], eip1271.MAGIC_VALUE[:])
			return ret, nil
		},
		CodeAtMap:    map[common.Address]bool{contractOwner: true},
		ChainIDValue: testChainID,
	}
}

type ingressEnv struct {
	swtch      *Switch
	opKey      *rsa.PrivateKey // held by the test even when the switch has no key
	opPub      []byte
	opID       uint64
	version    []byte
	chainCalls *int
	codeAt     *[]common.Address
	foreign    []*spec.Operator
	initKey    *rsa.PrivateKey
}

func newIngressEnv(t *testing.T, switchHasKey bool, node *stubs.Client) *ingressEnv {
	t.Helper()
	if node == nil {
		node = approvingNode()
	}
	opKey := mustRSAKey(t)
	opPub, err := spec_crypto.EncodeRSAPublicKey(&opKey.PublicKey)
	require.NoError(t, err)
	chainCalls := new(int)
	codeAt := &[]common.Address{}
	var swKey *rsa.PrivateKey
	if switchHasKey {
		swKey = opKey
	}
	version := []byte("test.version")
	const opID = uint64(1)
	return &ingressEnv{
		swtch:      NewSwitch(swKey, zap.NewNop(), version, opPub, opID, &ingressClient{Client: node, chainCalls: chainCalls, codeAt: codeAt}),
		opKey:      opKey,
		opPub:      opPub,
		opID:       opID,
		version:    version,
		chainCalls: chainCalls,
		codeAt:     codeAt,
		foreign:    foreignOperators(t, 2, 3, 4, 5, 6, 7, 8),
		initKey:    mustRSAKey(t),
	}
}

func (e *ingressEnv) self() *spec.Operator { return &spec.Operator{ID: e.opID, PubKey: e.opPub} }

func (e *ingressEnv) instances() int {
	e.swtch.Mtx.RLock()
	defer e.swtch.Mtx.RUnlock()
	return len(e.swtch.Instances)
}

func (e *ingressEnv) signedTransport(t *testing.T, msgType wire.TransportType, msg wire.SSZMarshaller, version []byte) (*wire.Transport, []byte, []byte) {
	t.Helper()
	data, err := msg.MarshalSSZ()
	require.NoError(t, err)
	transport := &wire.Transport{Type: msgType, Identifier: spec.NewID(), Data: data, Version: version}
	tBytes, err := transport.MarshalSSZ()
	require.NoError(t, err)
	initPub, err := spec_crypto.EncodeRSAPublicKey(&e.initKey.PublicKey)
	require.NoError(t, err)
	initSig, err := spec_crypto.SignRSA(e.initKey, tBytes)
	require.NoError(t, err)
	return transport, initPub, initSig
}

func (e *ingressEnv) initMessage(d deployment) *spec.Init {
	return &spec.Init{
		Operators:             append([]*spec.Operator{e.self()}, e.foreign[:3]...),
		T:                     3,
		WithdrawalCredentials: eth1Creds(),
		Fork:                  d.fork,
		Owner:                 contractOwner,
		Nonce:                 1,
		Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
		ChainID:               d.chainID,
		ContractAddress:       d.contract,
	}
}

func (e *ingressEnv) callInit(t *testing.T, init *spec.Init, version []byte) ([]byte, error) {
	t.Helper()
	transport, initPub, initSig := e.signedTransport(t, wire.InitMessageType, init, version)
	return e.swtch.InitInstance(transport.Identifier, transport, initPub, initSig)
}

// resignMessage carries this operator's own proof, signed by its own key, over a real BLS
// share encrypted to it.
func (e *ingressEnv) resignMessage(t *testing.T, d deployment, owner common.Address) *wire.ResignMessage {
	t.Helper()
	share := &bls.SecretKey{}
	share.SetByCSPRNG()
	enc, err := spec_crypto.Encrypt(&e.opKey.PublicKey, []byte(share.SerializeToHexStr()))
	require.NoError(t, err)
	validatorPK := blsSharePubKey(t)
	proof := &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: enc, SharePubKey: share.GetPublicKey().Serialize(), Owner: owner}
	return &wire.ResignMessage{
		Operators: []*spec.Operator{e.self()},
		Resign: &spec.Resign{
			ValidatorPubKey:       validatorPK,
			Fork:                  d.fork,
			WithdrawalCredentials: eth1Creds(),
			Owner:                 owner,
			Nonce:                 1,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               d.chainID,
			ContractAddress:       d.contract,
		},
		Proofs: []*spec.SignedProof{e.signProof(t, proof)},
	}
}

func (e *ingressEnv) signProof(t *testing.T, proof *spec.Proof) *spec.SignedProof {
	t.Helper()
	root, err := proof.HashTreeRoot()
	require.NoError(t, err)
	sig, err := spec_crypto.SignRSA(e.opKey, root[:])
	require.NoError(t, err)
	return &spec.SignedProof{Proof: proof, Signature: sig}
}

// reshareMessage places this operator in the old committee with its own proof signed by its
// own key, so the next private step after the ingress checks is decrypting its share.
func (e *ingressEnv) reshareMessage(t *testing.T, d deployment, owner common.Address) *wire.ReshareMessage {
	t.Helper()
	validatorPK := blsSharePubKey(t)
	oldOps := append([]*spec.Operator{e.self()}, e.foreign[:3]...)
	proofs := make([]*spec.SignedProof, 0, len(oldOps))
	for i := range oldOps {
		p := &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: bytesRepeat(0x01, 256), SharePubKey: blsSharePubKey(t), Owner: owner}
		if i == 0 {
			proofs = append(proofs, e.signProof(t, p))
			continue
		}
		proofs = append(proofs, &spec.SignedProof{Proof: p, Signature: bytesRepeat(0x00, 256)})
	}
	return &wire.ReshareMessage{
		Reshare: &spec.Reshare{
			ValidatorPubKey:       validatorPK,
			OldOperators:          oldOps,
			NewOperators:          e.foreign[3:7],
			OldT:                  3,
			NewT:                  3,
			Fork:                  d.fork,
			WithdrawalCredentials: eth1Creds(),
			Owner:                 owner,
			Nonce:                 1,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               d.chainID,
			ContractAddress:       d.contract,
		},
		Proofs: proofs,
	}
}

func (e *ingressEnv) callResign(t *testing.T, msgs []*wire.ResignMessage, ownerSig []byte, version []byte) ([][]byte, error) {
	t.Helper()
	transport, initPub, initSig := e.signedTransport(t, wire.SignedResignMessageType, &wire.SignedResign{Messages: msgs, Signature: ownerSig}, version)
	return e.swtch.HandleInstanceOperation(transport.Identifier, transport, initPub, initSig, "resign")
}

func (e *ingressEnv) callReshare(t *testing.T, msgs []*wire.ReshareMessage, ownerSig []byte, version []byte) ([][]byte, error) {
	t.Helper()
	transport, initPub, initSig := e.signedTransport(t, wire.SignedReshareMessageType, &wire.SignedReshare{Messages: msgs, Signature: ownerSig}, version)
	return e.swtch.HandleInstanceOperation(transport.Identifier, transport, initPub, initSig, "reshare")
}

var contractOwnerSig = bytesRepeat(0x00, 65)

// endpoint drives one ingress path with a single message for the given deployment.
type endpoint struct {
	name string
	call func(t *testing.T, e *ingressEnv, d deployment, version []byte) error
}

var ingressEndpoints = []endpoint{
	{"init", func(t *testing.T, e *ingressEnv, d deployment, version []byte) error {
		_, err := e.callInit(t, e.initMessage(d), version)
		return err
	}},
	{"resign", func(t *testing.T, e *ingressEnv, d deployment, version []byte) error {
		_, err := e.callResign(t, []*wire.ResignMessage{e.resignMessage(t, d, contractOwner)}, contractOwnerSig, version)
		return err
	}},
	{"reshare", func(t *testing.T, e *ingressEnv, d deployment, version []byte) error {
		_, err := e.callReshare(t, []*wire.ReshareMessage{e.reshareMessage(t, d, contractOwner)}, contractOwnerSig, version)
		return err
	}},
}

// requireReachesPrivateWork is the control: the same request for an enabled deployment gets
// past every ingress check to the operator's private key.
func requireReachesPrivateWork(t *testing.T, e *ingressEnv, ep endpoint, d deployment) {
	t.Helper()
	require.Panics(t, func() { _ = ep.call(t, e, d, e.version) }, "control: an enabled deployment must reach the operator's key")
}

// A message for a deployment that is not enabled is refused on every ingress path before an
// instance is created, before the node is asked anything and before the operator's key is used.
func TestIngressRefusesUnsupportedNetwork(t *testing.T) {
	for _, ep := range ingressEndpoints {
		t.Run(ep.name, func(t *testing.T) {
			e := newIngressEnv(t, false, nil)
			for _, tc := range refusedDeployments() {
				t.Run(tc.name, func(t *testing.T) {
					requireReachesPrivateWork(t, e, ep, hoodiDeployment)
					calls, owners := *e.chainCalls, len(*e.codeAt)

					var err error
					require.NotPanics(t, func() { err = ep.call(t, e, tc.d, e.version) })
					require.Error(t, err)
					require.True(t, errors.Is(err, crypto.ErrUnsupportedMessageNetwork), "got %v", err)
					require.Zero(t, e.instances())
					require.Equal(t, calls, *e.chainCalls, "the node must not be queried")
					require.Equal(t, owners, len(*e.codeAt), "owner authorisation must not start")

					requireReachesPrivateWork(t, e, ep, stageDeployment)
				})
			}
		})
	}
}

// With a real key, an init for an enabled deployment creates exactly one instance and one for
// any other deployment creates none.
func TestInitCreatesInstanceOnlyForEnabledNetwork(t *testing.T) {
	e := newIngressEnv(t, true, nil)
	for _, tc := range refusedDeployments() {
		t.Run(tc.name, func(t *testing.T) {
			before := e.instances()
			_, err := e.callInit(t, e.initMessage(tc.d), e.version)
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)
			require.Equal(t, before, e.instances())

			resp, err := e.callInit(t, e.initMessage(hoodiDeployment), e.version)
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.Equal(t, before+1, e.instances())
		})
	}
}

var errNodeDown = errors.New("node unavailable")

// On resign and reshare the operator compares the message's chain ID with its own node's
// before owner authorisation and before any private work. A different chain, or a node
// error, refuses the request.
func TestNodeChainCheckedBeforePrivateWork(t *testing.T) {
	nodes := []struct {
		name    string
		chainID uint64
		err     error
	}{
		{"mainnet_node", 1, nil},
		{"holesky_node", 17000, nil},
		{"hoodi_plus_one_node", testChainID + 1, nil},
		{"node_error", testChainID, errNodeDown},
	}
	for _, ep := range ingressEndpoints[1:] {
		t.Run(ep.name, func(t *testing.T) {
			for _, n := range nodes {
				t.Run(n.name, func(t *testing.T) {
					requireReachesPrivateWork(t, newIngressEnv(t, false, nil), ep, hoodiDeployment)

					node := approvingNode()
					node.ChainIDValue = n.chainID
					node.ChainIDErr = n.err
					e := newIngressEnv(t, false, node)
					for _, d := range []deployment{hoodiDeployment, stageDeployment} {
						var err error
						require.NotPanics(t, func() { err = ep.call(t, e, d, e.version) })
						require.Error(t, err)
						if n.err != nil {
							require.ErrorIs(t, err, errNodeDown)
						} else {
							require.ErrorIs(t, err, ErrNodeChainMismatch)
							require.Contains(t, err.Error(), fmt.Sprintf("%d", n.chainID))
							require.Contains(t, err.Error(), fmt.Sprintf("%d", testChainID))
						}
						require.Zero(t, e.instances())
						require.Empty(t, *e.codeAt, "owner authorisation must not start")
					}
					require.Positive(t, *e.chainCalls)

					requireReachesPrivateWork(t, newIngressEnv(t, false, nil), ep, stageDeployment)
				})
			}
		})
	}
}

// Init does not consult the node: an operator whose node is down or on another chain still
// starts a key generation for an enabled deployment.
func TestInitDoesNotQueryNodeChain(t *testing.T) {
	for _, n := range []struct {
		name    string
		chainID uint64
		err     error
	}{{"node_error", 0, errNodeDown}, {"mainnet_node", 1, nil}} {
		t.Run(n.name, func(t *testing.T) {
			node := approvingNode()
			node.ChainIDValue = n.chainID
			node.ChainIDErr = n.err
			e := newIngressEnv(t, true, node)
			for _, d := range []deployment{hoodiDeployment, stageDeployment} {
				resp, err := e.callInit(t, e.initMessage(d), e.version)
				require.NoError(t, err)
				require.NotNil(t, resp)
			}
			require.Equal(t, 2, e.instances())
			require.Zero(t, *e.chainCalls)
		})
	}
}

// One message for a deployment that is not enabled refuses the whole batch, wherever it sits,
// and no instance runs for the other messages.
func TestIngressRefusesBatchWithOneUnsupportedMessage(t *testing.T) {
	bad := deployment{testFork, 1, testContract}
	for _, badFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("resign/bad_first_%v", badFirst), func(t *testing.T) {
			e := newIngressEnv(t, false, nil)
			msgs := []*wire.ResignMessage{e.resignMessage(t, hoodiDeployment, contractOwner), e.resignMessage(t, bad, contractOwner)}
			if badFirst {
				msgs[0], msgs[1] = msgs[1], msgs[0]
			}
			var err error
			require.NotPanics(t, func() { _, err = e.callResign(t, msgs, contractOwnerSig, e.version) })
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)
			require.Zero(t, e.instances())
			require.Zero(t, *e.chainCalls)
			require.Empty(t, *e.codeAt)

			require.Panics(t, func() {
				_, _ = e.callResign(t, []*wire.ResignMessage{e.resignMessage(t, hoodiDeployment, contractOwner), e.resignMessage(t, hoodiDeployment, contractOwner)}, contractOwnerSig, e.version)
			}, "control: a batch of one enabled deployment reaches the operator's key")
		})
		t.Run(fmt.Sprintf("reshare/bad_first_%v", badFirst), func(t *testing.T) {
			e := newIngressEnv(t, false, nil)
			msgs := []*wire.ReshareMessage{e.reshareMessage(t, hoodiDeployment, contractOwner), e.reshareMessage(t, bad, contractOwner)}
			if badFirst {
				msgs[0], msgs[1] = msgs[1], msgs[0]
			}
			var err error
			require.NotPanics(t, func() { _, err = e.callReshare(t, msgs, contractOwnerSig, e.version) })
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)
			require.Zero(t, e.instances())
			require.Zero(t, *e.chainCalls)
			require.Empty(t, *e.codeAt)

			require.Panics(t, func() {
				_, _ = e.callReshare(t, []*wire.ReshareMessage{e.reshareMessage(t, hoodiDeployment, contractOwner), e.reshareMessage(t, hoodiDeployment, contractOwner)}, contractOwnerSig, e.version)
			}, "control: a batch of one enabled deployment reaches the operator's key")
		})
	}
}

// An initiator on another version is refused on all three ingress paths before any other
// check, whatever deployment the message names.
func TestIngressRefusesOtherVersion(t *testing.T) {
	for _, ep := range ingressEndpoints {
		t.Run(ep.name, func(t *testing.T) {
			e := newIngressEnv(t, false, nil)
			for _, v := range []string{"other.version", "test.version.1", ""} {
				for _, d := range []deployment{hoodiDeployment, stageDeployment} {
					var err error
					require.NotPanics(t, func() { err = ep.call(t, e, d, []byte(v)) })
					require.Error(t, err)
					require.Contains(t, err.Error(), "wrong version")
					if ep.name != "init" {
						require.ErrorIs(t, err, ErrVersionMismatch)
					}
					require.Zero(t, e.instances())
					require.Zero(t, *e.chainCalls)
				}
			}
			requireReachesPrivateWork(t, e, ep, hoodiDeployment)
		})
	}
}

// eoaOwner is a deterministic test key for an externally owned owner account.
func eoaOwner(t *testing.T) (*ecdsa.PrivateKey, common.Address) {
	t.Helper()
	k, err := eth_crypto.ToECDSA(eth_crypto.Keccak256([]byte("operator ingress test owner")))
	require.NoError(t, err)
	return k, eth_crypto.PubkeyToAddress(k.PublicKey)
}

func ownerSign(t *testing.T, key *ecdsa.PrivateKey, msgs interface{}) []byte {
	t.Helper()
	hash, err := utils.GetMessageHash(msgs)
	require.NoError(t, err)
	sig, err := eth_crypto.Sign(hash[:], key)
	require.NoError(t, err)
	return sig
}

// eoaNode is a node on the Hoodi chain where every owner is an externally owned account.
func eoaNode() *stubs.Client {
	return &stubs.Client{
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) { return nil, nil },
		ChainIDValue:  testChainID,
	}
}

// The owner signs the hash of the messages including their deployment fields. A valid owner
// signature over the same request for another deployment or another chain does not authorise
// it, on resign or on reshare.
func TestOwnerSignatureBindsDeployment(t *testing.T) {
	key, owner := eoaOwner(t)
	others := []struct {
		name string
		d    deployment
	}{
		{"other_hoodi_deployment", stageDeployment},
		{"other_chain", deployment{testFork, 1, testContract}},
		{"no_deployment", deployment{}},
	}
	t.Run("resign", func(t *testing.T) {
		e := newIngressEnv(t, false, eoaNode())
		for _, o := range others {
			t.Run(o.name, func(t *testing.T) {
				msg := e.resignMessage(t, hoodiDeployment, owner)
				require.Panics(t, func() {
					_, _ = e.callResign(t, []*wire.ResignMessage{msg}, ownerSign(t, key, []*wire.ResignMessage{msg}), e.version)
				}, "control: the owner's signature over this request authorises it")

				signed := *msg.Resign
				signed.Fork, signed.ChainID, signed.ContractAddress = o.d.fork, o.d.chainID, o.d.contract
				other := &wire.ResignMessage{Operators: msg.Operators, Resign: &signed, Proofs: msg.Proofs}
				before := len(*e.codeAt)
				var err error
				require.NotPanics(t, func() {
					_, err = e.callResign(t, []*wire.ResignMessage{msg}, ownerSign(t, key, []*wire.ResignMessage{other}), e.version)
				})
				require.ErrorContains(t, err, "failed to verify signed message by owner")
				require.Zero(t, e.instances())
				require.Greater(t, len(*e.codeAt), before, "the refusal comes from owner authorisation")
			})
		}
	})
	t.Run("reshare", func(t *testing.T) {
		e := newIngressEnv(t, false, eoaNode())
		for _, o := range others {
			t.Run(o.name, func(t *testing.T) {
				msg := e.reshareMessage(t, hoodiDeployment, owner)
				require.Panics(t, func() {
					_, _ = e.callReshare(t, []*wire.ReshareMessage{msg}, ownerSign(t, key, []*wire.ReshareMessage{msg}), e.version)
				}, "control: the owner's signature over this request authorises it")

				signed := *msg.Reshare
				signed.Fork, signed.ChainID, signed.ContractAddress = o.d.fork, o.d.chainID, o.d.contract
				other := &wire.ReshareMessage{Reshare: &signed, Proofs: msg.Proofs}
				before := len(*e.codeAt)
				var err error
				require.NotPanics(t, func() {
					_, err = e.callReshare(t, []*wire.ReshareMessage{msg}, ownerSign(t, key, []*wire.ReshareMessage{other}), e.version)
				})
				require.ErrorContains(t, err, "failed to verify signed message by owner")
				require.Zero(t, e.instances())
				require.Greater(t, len(*e.codeAt), before, "the refusal comes from owner authorisation")
			})
		}
	})
}

func instanceNetwork(t *testing.T, e *ingressEnv) []crypto.Network {
	t.Helper()
	e.swtch.Mtx.RLock()
	defer e.swtch.Mtx.RUnlock()
	var out []crypto.Network
	for _, inst := range e.swtch.Instances {
		w, ok := inst.(*instWrapper)
		require.True(t, ok)
		out = append(out, w.Network())
	}
	return out
}

// Each instance is bound to the table entry of the deployment its message named when the
// instance was created.
func TestInstanceBindsNetwork(t *testing.T) {
	hoodi, err := crypto.ResolveNetwork("hoodi")
	require.NoError(t, err)
	stage, err := crypto.ResolveNetwork("hoodi-stage")
	require.NoError(t, err)
	require.NotEqual(t, hoodi, stage)

	for _, tc := range []struct {
		name string
		d    deployment
		want crypto.Network
	}{{"hoodi", hoodiDeployment, hoodi}, {"hoodi-stage", stageDeployment, stage}} {
		t.Run("init/"+tc.name, func(t *testing.T) {
			e := newIngressEnv(t, true, nil)
			_, err := e.callInit(t, e.initMessage(tc.d), e.version)
			require.NoError(t, err)
			require.Equal(t, []crypto.Network{tc.want}, instanceNetwork(t, e))
		})
		t.Run("resign/"+tc.name, func(t *testing.T) {
			e := newIngressEnv(t, true, nil)
			resps, err := e.callResign(t, []*wire.ResignMessage{e.resignMessage(t, tc.d, contractOwner)}, contractOwnerSig, e.version)
			require.NoError(t, err)
			require.Len(t, resps, 1)
			require.Equal(t, []crypto.Network{tc.want}, instanceNetwork(t, e))
		})
	}
}

// maskingEnv is an operator server with the real routes whose log is captured.
func newMaskingEnv(t *testing.T) (*ingressEnv, *Server, *observer.ObservedLogs) {
	t.Helper()
	e := newIngressEnv(t, true, nil)
	core, logs := observer.New(zapcore.DebugLevel)
	server := &Server{Logger: zap.New(core), Router: chi.NewRouter(), State: e.swtch}
	RegisterRoutes(server)
	return e, server, logs
}

func postResign(t *testing.T, e *ingressEnv, server *Server, msg *wire.ResignMessage) *httptest.ResponseRecorder {
	t.Helper()
	transport, initPub, initSig := e.signedTransport(t, wire.SignedResignMessageType, &wire.SignedResign{Messages: []*wire.ResignMessage{msg}, Signature: contractOwnerSig}, e.version)
	body, err := (&wire.SignedTransport{Message: transport, Signer: initPub, Signature: initSig}).MarshalSSZ()
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	server.Router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/resign", bytes.NewReader(body)))
	return rec
}

// A resign whose authenticated proof carries a share that does not decrypt, does not decode,
// or decodes to a key other than the proof's share key, fails with the same generic response.
// The operator's log keeps the existing entries for the first two failures, and logs the new
// one the same way without any share material.
func TestResignRouteMasksShareFailures(t *testing.T) {
	const prefix = "resign: failed to run instance: resign: failed to create instance: "
	notAShare := []byte("not a share")
	herumiErr := (&bls.SecretKey{}).SetHexString(string(notAShare))
	require.Error(t, herumiErr)
	other := &bls.SecretKey{}
	other.SetByCSPRNG()

	cases := []struct {
		name    string
		mutate  func(t *testing.T, e *ingressEnv, p *spec.Proof)
		wantLog string // empty: checked by prefix and absence of secrets
	}{
		{"share_does_not_decrypt", func(t *testing.T, e *ingressEnv, p *spec.Proof) {
			p.EncryptedShare = bytesRepeat(0x07, 256)
		}, prefix + "failed to decrypt encrypted share: " + rsa.ErrDecryption.Error()},
		{"plaintext_is_not_a_share", func(t *testing.T, e *ingressEnv, p *spec.Proof) {
			enc, err := spec_crypto.Encrypt(&e.opKey.PublicKey, notAShare)
			require.NoError(t, err)
			p.EncryptedShare = enc
		}, prefix + "failed to deserialize private share bytes to BLS secret key: " + herumiErr.Error()},
		{"share_of_another_key", func(t *testing.T, e *ingressEnv, p *spec.Proof) {
			enc, err := spec_crypto.Encrypt(&e.opKey.PublicKey, []byte(other.SerializeToHexStr()))
			require.NoError(t, err)
			p.EncryptedShare = enc
		}, ""},
	}

	var bodies []string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, server, logs := newMaskingEnv(t)
			ok := postResign(t, e, server, e.resignMessage(t, hoodiDeployment, contractOwner))
			require.Equal(t, http.StatusOK, ok.Code, "control: a valid resign succeeds")

			msg := e.resignMessage(t, hoodiDeployment, contractOwner)
			p := *msg.Proofs[0].Proof
			tc.mutate(t, e, &p)
			msg.Proofs[0] = e.signProof(t, &p)
			rec := postResign(t, e, server, msg)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			body, err := wire.ParseAsError(rec.Body.Bytes())
			require.NoError(t, err)
			require.Equal(t, string(wire.InitiatorErrorCodeCeremonyFailed), body)
			bodies = append(bodies, rec.Body.String())

			entries := logs.FilterMessage("error resigning instance").AllUntimed()
			require.Len(t, entries, 1)
			require.Equal(t, zapcore.ErrorLevel, entries[0].Level)
			logged, _ := entries[0].ContextMap()["error"].(string)
			if tc.wantLog != "" {
				require.Equal(t, tc.wantLog, logged)
			} else {
				require.True(t, len(logged) > len(prefix) && logged[:len(prefix)] == prefix, "got %q", logged)
				require.NotContains(t, logged, other.SerializeToHexStr())
				require.NotContains(t, logged, fmt.Sprintf("%x", other.Serialize()))
			}

			after := postResign(t, e, server, e.resignMessage(t, stageDeployment, contractOwner))
			require.Equal(t, http.StatusOK, after.Code, "control after")
		})
	}
	require.Len(t, bodies, len(cases))
	for _, b := range bodies[1:] {
		require.Equal(t, bodies[0], b, "every share failure must look the same to the initiator")
	}
}
