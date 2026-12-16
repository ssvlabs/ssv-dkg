package integration_test

// End-to-end tests of the deployment a ceremony is bound to, on real TLS operators: every
// ceremony carries the selected deployment and every operator instance is bound to it; the
// initiator refuses a deployment that is not enabled before any request; the owner's signature
// binds the deployment; an operator whose node is on another chain, or that runs another
// version, refuses resign and reshare; and the initiator authenticates each operator's signed
// result message before it checks the results.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// testChainID is the Hoodi chain ID the operators' nodes report.
const testChainID = uint64(560048)

var (
	testNetwork  = mustNetwork("hoodi")
	stageNetwork = mustNetwork("hoodi-stage")
)

func mustNetwork(name string) crypto.Network {
	n, err := crypto.ResolveNetwork(name)
	if err != nil {
		panic(err)
	}
	return n
}

// hoodiNode is an Ethereum node on the Hoodi chain where every owner is an externally owned account.
func hoodiNode() *stubs.Client {
	return &stubs.Client{
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) { return nil, nil },
		ChainIDValue:  testChainID,
	}
}

type ceremonyEnv struct {
	servers  []*test_utils.TestOperator
	byID     map[uint64]*test_utils.TestOperator
	ops      wire.OperatorsCLI
	clnt     *initiator.Initiator
	sk       *ecdsa.PrivateKey
	owner    common.Address
	withdraw common.Address
}

func newCeremonyEnv(t *testing.T, node *stubs.Client, ids []uint64) *ceremonyEnv {
	t.Helper()
	servers, ops := createOperatorsWithIDs(t, ids, testVersion, node)
	t.Cleanup(func() {
		for _, srv := range servers {
			srv.HttpSrv.Close()
		}
	})
	clnt, err := initiator.New(ops, zap.L().Named("integration-tests"), testVersion, rootCert, false)
	require.NoError(t, err)
	sk, err := eth_crypto.GenerateKey()
	require.NoError(t, err)
	byID := map[uint64]*test_utils.TestOperator{}
	for _, s := range servers {
		byID[s.ID] = s
	}
	return &ceremonyEnv{servers: servers, byID: byID, ops: ops, clnt: clnt, sk: sk, owner: eth_crypto.PubkeyToAddress(sk.PublicKey), withdraw: newEthAddress(t)}
}

// initValidator runs a key generation for the committee and returns its verified proofs.
func (e *ceremonyEnv) initValidator(t *testing.T, network crypto.Network, ids []uint64) []*spec.SignedProof {
	t.Helper()
	dd, ks, proofs, err := e.clnt.StartDKG(spec.NewID(), eth1Creds(e.withdraw), ids, network, e.owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
	require.NoError(t, err)
	require.NoError(t, validator.ValidateResults([]*wire.DepositDataCLI{dd}, ks, [][]*wire.SignedProof{proofs}, 1, e.owner, 0, e.withdraw))
	return toSpecSignedProofs(proofs)
}

// instanceNetworks returns the deployment of every instance an operator holds.
func instanceNetworks(t *testing.T, srv *test_utils.TestOperator) []crypto.Network {
	t.Helper()
	srv.Srv.State.Mtx.RLock()
	defer srv.Srv.State.Mtx.RUnlock()
	var out []crypto.Network
	for _, inst := range srv.Srv.State.Instances {
		bound, ok := inst.(interface{ Network() crypto.Network })
		require.True(t, ok, "an instance must expose the deployment it is bound to")
		out = append(out, bound.Network())
	}
	return out
}

func requireAllInstancesOn(t *testing.T, e *ceremonyEnv, ids []uint64, want crypto.Network) {
	t.Helper()
	for _, id := range ids {
		nets := instanceNetworks(t, e.byID[id])
		require.NotEmpty(t, nets, "operator %d", id)
		for _, n := range nets {
			require.Equal(t, want, n, "operator %d", id)
		}
	}
}

// Init, resign and reshare on each committee size complete for the selected deployment, every
// operator's instances are bound to that deployment, and the reshared validator's keyshares
// name exactly the new committee.
func TestCeremoniesCarryDeployment(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	for _, n := range []int{4, 7, 10, 13} {
		for _, network := range []crypto.Network{testNetwork, stageNetwork} {
			if n > 4 && network.Name == "hoodi" {
				continue // larger committees run on the second deployment only, to bound the run time
			}
			n, network := n, network
			t.Run(fmt.Sprintf("%s/%d", network.Name, n), func(t *testing.T) {
				t.Parallel()
				e := newCeremonyEnv(t, hoodiNode(), all)
				ids := all[:n]
				proofs := e.initValidator(t, network, ids)
				requireAllInstancesOn(t, e, ids, network)

				rMsg, err := e.clnt.ConstructResignMessage(ids, proofs[0].Proof.ValidatorPubKey, network, eth1Creds(e.withdraw), e.owner, 1, uint64(spec_crypto.MIN_ACTIVATION_BALANCE), proofs)
				require.NoError(t, err)
				require.Equal(t, network.ChainID, rMsg.Resign.ChainID)
				require.Equal(t, [20]byte(network.ContractAddress), rMsg.Resign.ContractAddress)
				dd, ks, ps, err := executeResign(t, e.clnt, []*wire.ResignMessage{rMsg}, e.sk)
				require.NoError(t, err)
				require.NoError(t, validator.ValidateResults(dd, ks[0], ps, 1, e.owner, 1, e.withdraw))
				requireAllInstancesOn(t, e, ids, network)

				// the old and new committees of a reshare together hold at most 13 operators, the
				// most one request carries, so the 13-operator committee reshares to 10 operators
				newN := n
				if n == 13 {
					newN = 10
				}
				newIDs := all[1 : newN+1]
				union := all[:n+1]
				if n == 13 {
					union = all[:13]
				}
				shMsg, err := e.clnt.ConstructReshareMessage(ids, newIDs, proofs[0].Proof.ValidatorPubKey, network, eth1Creds(e.withdraw), e.owner, 2, uint64(spec_crypto.MIN_ACTIVATION_BALANCE), proofs)
				require.NoError(t, err)
				require.Equal(t, network.ChainID, shMsg.Reshare.ChainID)
				require.Equal(t, [20]byte(network.ContractAddress), shMsg.Reshare.ContractAddress)
				dd, ks, ps, err = executeReshare(t, e.clnt, []*wire.ReshareMessage{shMsg}, e.sk)
				require.NoError(t, err)
				require.NoError(t, validator.ValidateResults(dd, ks[0], ps, 1, e.owner, 2, e.withdraw))
				require.Len(t, ps[0], len(newIDs), "one proof from every new operator")
				require.Equal(t, newIDs, ks[0].Shares[0].Payload.OperatorIDs)
				requireAllInstancesOn(t, e, union, network)
			})
		}
	}
}

// requestSpy stands in for every operator and counts the requests that reach it.
type requestSpy struct {
	srv   *httptest.Server
	count atomic.Int64
}

func newRequestSpy(t *testing.T) *requestSpy {
	t.Helper()
	s := &requestSpy{}
	srv, err := test_utils.NewLocalHTTPSTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.count.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}), operatorCert, operatorKey)
	require.NoError(t, err)
	s.srv = srv
	t.Cleanup(srv.Close)
	return s
}

// The initiator refuses a deployment that is not enabled, on every ceremony, before it sends
// anything to an operator.
func TestInitiatorRefusesDisabledNetwork(t *testing.T) {
	t.Parallel()
	var mainnet crypto.Network
	for _, n := range crypto.KnownNetworks() {
		if n.Name == "mainnet" {
			mainnet = n
		}
	}
	require.Equal(t, uint64(1), mainnet.ChainID)
	mixed := testNetwork
	mixed.ContractAddress = mainnet.ContractAddress
	otherChain := stageNetwork
	otherChain.ChainID = 1
	enabledMainnet := mainnet
	enabledMainnet.Supported = true

	spy := newRequestSpy(t)
	ids := []uint64{1, 2, 3, 4}
	var ops wire.OperatorsCLI
	var specOps []*spec.Operator
	for _, id := range ids {
		_, pub, err := spec_crypto.GenerateRSAKeys()
		require.NoError(t, err)
		enc, err := spec_crypto.EncodeRSAPublicKey(pub)
		require.NoError(t, err)
		ops = append(ops, wire.OperatorCLI{Addr: spy.srv.URL, ID: id, PubKey: pub})
		specOps = append(specOps, &spec.Operator{ID: id, PubKey: enc})
	}
	clnt, err := initiator.New(ops, zap.L().Named("integration-tests"), testVersion, rootCert, false)
	require.NoError(t, err)
	owner := newEthAddress(t)
	creds := eth1Creds(newEthAddress(t))
	amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)
	validatorPK := bytes.Repeat([]byte{0xaa}, 48)
	proofs := []*spec.SignedProof{}
	for range ids {
		proofs = append(proofs, &spec.SignedProof{Proof: &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: bytes.Repeat([]byte{1}, 256), SharePubKey: bytes.Repeat([]byte{2}, 48), Owner: owner}, Signature: bytes.Repeat([]byte{3}, 256)})
	}

	for _, tc := range []struct {
		name    string
		network crypto.Network
	}{
		{"mainnet", mainnet},
		{"mainnet_marked_enabled", enabledMainnet},
		{"zero", crypto.Network{}},
		{"hoodi_with_mainnet_contract", mixed},
		{"hoodi_stage_with_chain_1", otherChain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := spy.count.Load()

			_, _, _, err := clnt.StartDKG(spec.NewID(), creds, ids, tc.network, owner, 0, amount)
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)

			_, err = clnt.ConstructResignMessage(ids, validatorPK, tc.network, creds, owner, 0, amount, proofs)
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)
			_, err = clnt.ConstructReshareMessage(ids, []uint64{1, 2, 3, 4}, validatorPK, tc.network, creds, owner, 0, amount, proofs)
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)

			resign := &wire.ResignMessage{Operators: specOps, Resign: &spec.Resign{
				ValidatorPubKey: validatorPK, Fork: tc.network.ForkVersion(), WithdrawalCredentials: creds, Owner: owner, Amount: amount,
				ChainID: tc.network.ChainID, ContractAddress: tc.network.ContractAddress,
			}, Proofs: proofs}
			_, _, _, err = clnt.StartResigning(spec.NewID(), &wire.SignedResign{Messages: []*wire.ResignMessage{resign}, Signature: bytes.Repeat([]byte{0}, 65)})
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)

			reshare := &wire.ReshareMessage{Reshare: &spec.Reshare{
				ValidatorPubKey: validatorPK, OldOperators: specOps, NewOperators: specOps, OldT: 3, NewT: 3,
				Fork: tc.network.ForkVersion(), WithdrawalCredentials: creds, Owner: owner, Amount: amount,
				ChainID: tc.network.ChainID, ContractAddress: tc.network.ContractAddress,
			}, Proofs: proofs}
			_, _, _, err = clnt.StartResharing(spec.NewID(), &wire.SignedReshare{Messages: []*wire.ReshareMessage{reshare}, Signature: bytes.Repeat([]byte{0}, 65)})
			require.ErrorIs(t, err, crypto.ErrUnsupportedMessageNetwork)

			require.Equal(t, before, spy.count.Load(), "no request may be sent")

			// control: the enabled deployment reaches the operators
			_, _, _, err = clnt.StartDKG(spec.NewID(), creds, ids, testNetwork, owner, 0, amount)
			require.Error(t, err, "the stand-in operators refuse")
			require.Greater(t, spy.count.Load(), before)
		})
	}
}

// The owner's signature over the request for the other Hoodi deployment, or for another chain,
// does not authorise resign or reshare; the operators answer with the generic failure code.
func TestOwnerSignatureForOtherDeploymentRefused(t *testing.T) {
	t.Parallel()
	ids := []uint64{11, 22, 33, 44}
	newIDs := []uint64{22, 33, 44, 55}
	e := newCeremonyEnv(t, hoodiNode(), []uint64{11, 22, 33, 44, 55})
	proofs := e.initValidator(t, testNetwork, ids)
	amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)

	for _, other := range []struct {
		name     string
		chainID  uint64
		contract [20]byte
	}{
		{"other_hoodi_deployment", stageNetwork.ChainID, [20]byte(stageNetwork.ContractAddress)},
		{"other_chain", 1, [20]byte(testNetwork.ContractAddress)},
	} {
		t.Run("resign/"+other.name, func(t *testing.T) {
			msg, err := e.clnt.ConstructResignMessage(ids, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, 3, amount, proofs)
			require.NoError(t, err)
			signed := *msg.Resign
			signed.ChainID, signed.ContractAddress = other.chainID, other.contract
			sig := signMessages(t, []*wire.ResignMessage{{Operators: msg.Operators, Resign: &signed, Proofs: msg.Proofs}}, e.sk)
			_, _, _, err = e.clnt.StartResigning(spec.NewID(), &wire.SignedResign{Messages: []*wire.ResignMessage{msg}, Signature: sig})
			require.ErrorContains(t, err, string(wire.InitiatorErrorCodeCeremonyFailed))

			_, _, _, err = executeResign(t, e.clnt, []*wire.ResignMessage{msg}, e.sk)
			require.NoError(t, err, "control: the owner's signature over this request authorises it")
		})
		t.Run("reshare/"+other.name, func(t *testing.T) {
			msg, err := e.clnt.ConstructReshareMessage(ids, newIDs, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, 4, amount, proofs)
			require.NoError(t, err)
			signed := *msg.Reshare
			signed.ChainID, signed.ContractAddress = other.chainID, other.contract
			sig := signMessages(t, []*wire.ReshareMessage{{Reshare: &signed, Proofs: msg.Proofs}}, e.sk)
			_, _, _, err = e.clnt.StartResharing(spec.NewID(), &wire.SignedReshare{Messages: []*wire.ReshareMessage{msg}, Signature: sig})
			require.ErrorContains(t, err, string(wire.InitiatorErrorCodeCeremonyFailed))

			_, _, _, err = executeReshare(t, e.clnt, []*wire.ReshareMessage{msg}, e.sk)
			require.NoError(t, err, "control: the owner's signature over this request authorises it")
		})
	}
}

// Operators whose node reports another chain, or fails, refuse resign and reshare; init does not
// depend on the node. The same operators accept once their node is on the Hoodi chain.
func TestNodeOnOtherChainRefusesResignAndReshare(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		chainID uint64
		err     error
	}{
		{"mainnet_node", 1, nil},
		{"node_error", testChainID, errNodeUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			node := hoodiNode()
			node.ChainIDValue, node.ChainIDErr = tc.chainID, tc.err
			ids := []uint64{11, 22, 33, 44}
			newIDs := []uint64{22, 33, 44, 55}
			e := newCeremonyEnv(t, node, []uint64{11, 22, 33, 44, 55})
			proofs := e.initValidator(t, testNetwork, ids)
			amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)

			rMsg, err := e.clnt.ConstructResignMessage(ids, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, 5, amount, proofs)
			require.NoError(t, err)
			_, _, _, err = executeResign(t, e.clnt, []*wire.ResignMessage{rMsg}, e.sk)
			require.ErrorContains(t, err, string(wire.InitiatorErrorCodeCeremonyFailed))
			shMsg, err := e.clnt.ConstructReshareMessage(ids, newIDs, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, 6, amount, proofs)
			require.NoError(t, err)
			_, _, _, err = executeReshare(t, e.clnt, []*wire.ReshareMessage{shMsg}, e.sk)
			require.ErrorContains(t, err, string(wire.InitiatorErrorCodeCeremonyFailed))

			// control after: the node now reports the Hoodi chain
			node.ChainIDValue, node.ChainIDErr = testChainID, nil
			_, _, _, err = executeResign(t, e.clnt, []*wire.ResignMessage{rMsg}, e.sk)
			require.NoError(t, err)
			_, _, _, err = executeReshare(t, e.clnt, []*wire.ReshareMessage{shMsg}, e.sk)
			require.NoError(t, err)
		})
	}
}

type nodeError string

func (e nodeError) Error() string { return string(e) }

const errNodeUnavailable = nodeError("node unavailable")

// An operator on another version refuses resign, and refuses reshare when it is in the new
// committee; the initiator reports the version mismatch.
func TestMixedOperatorVersionsRefused(t *testing.T) {
	t.Parallel()
	ids := []uint64{11, 22, 33, 44}
	e := newCeremonyEnv(t, hoodiNode(), []uint64{11, 22, 33, 44, 55})
	proofs := e.initValidator(t, testNetwork, ids)
	amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)
	rMsg, err := e.clnt.ConstructResignMessage(ids, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, 7, amount, proofs)
	require.NoError(t, err)
	shMsg, err := e.clnt.ConstructReshareMessage(ids, []uint64{11, 33, 44, 55}, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, 8, amount, proofs)
	require.NoError(t, err)

	e.byID[11].Srv.State.Version = []byte("other.version")
	_, _, _, err = executeResign(t, e.clnt, []*wire.ResignMessage{rMsg}, e.sk)
	require.ErrorContains(t, err, "wrong version")
	_, _, _, err = executeReshare(t, e.clnt, []*wire.ReshareMessage{shMsg}, e.sk)
	require.ErrorContains(t, err, "wrong version")

	e.byID[11].Srv.State.Version = []byte(testVersion)
	_, _, _, err = executeResign(t, e.clnt, []*wire.ResignMessage{rMsg}, e.sk)
	require.NoError(t, err, "control after")
	_, _, _, err = executeReshare(t, e.clnt, []*wire.ReshareMessage{shMsg}, e.sk)
	require.NoError(t, err, "control after")
}

// tamperingProxy forwards to one operator and, while armed, flips a bit of the RSA signature on
// every result message that operator returns, leaving the result itself intact.
type tamperingProxy struct {
	srv      *httptest.Server
	armed    atomic.Bool
	mu       sync.Mutex
	tampered int
}

func newTamperingProxy(t *testing.T, target string) *tamperingProxy {
	t.Helper()
	p := &tamperingProxy{}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // forwards to a local test operator
	srv, err := test_utils.NewLocalHTTPSTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := http.NewRequest(r.Method, target+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		if p.armed.Load() && resp.StatusCode == http.StatusOK {
			out = p.tamper(out)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
	}), operatorCert, operatorKey)
	require.NoError(t, err)
	p.srv = srv
	t.Cleanup(srv.Close)
	return p
}

func (p *tamperingProxy) tamperOne(b []byte) ([]byte, bool) {
	st := &wire.SignedTransport{}
	if err := st.UnmarshalSSZ(b); err != nil || st.Message == nil || st.Message.Type != wire.OutputMessageType {
		return b, false
	}
	st.Signature[0] ^= 0x01
	out, err := st.MarshalSSZ()
	if err != nil {
		return b, false
	}
	return out, true
}

func (p *tamperingProxy) tamper(body []byte) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if out, ok := p.tamperOne(body); ok {
		p.tampered++
		return out
	}
	parts, err := utils.UnflattenResponseMsgs(body)
	if err != nil {
		return body
	}
	changed := false
	for i := range parts {
		if out, ok := p.tamperOne(parts[i]); ok {
			parts[i] = out
			changed = true
			p.tampered++
		}
	}
	if !changed {
		return body
	}
	return utils.FlattenReponseMsgs(parts)
}

func (p *tamperingProxy) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tampered
}

// The initiator checks the RSA signature of each operator's result message before it checks
// the results: a result whose message signature was altered in transit fails that check on
// init, resign and reshare, and the same ceremonies through the unarmed proxy succeed.
func TestResultMessagesAuthenticatedBeforeValidation(t *testing.T) {
	t.Parallel()
	ids := []uint64{11, 22, 33, 44}
	all := []uint64{11, 22, 33, 44, 55}
	servers, ops := createOperatorsWithIDs(t, all, testVersion, hoodiNode())
	t.Cleanup(func() {
		for _, srv := range servers {
			srv.HttpSrv.Close()
		}
	})
	proxy := newTamperingProxy(t, servers[0].HttpSrv.URL)
	ops[0].Addr = proxy.srv.URL
	clnt, err := initiator.New(ops, zap.L().Named("integration-tests"), testVersion, rootCert, false)
	require.NoError(t, err)
	sk, err := eth_crypto.GenerateKey()
	require.NoError(t, err)
	owner := eth_crypto.PubkeyToAddress(sk.PublicKey)
	withdraw := newEthAddress(t)
	amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)

	// init
	proxy.armed.Store(true)
	_, _, _, err = clnt.StartDKG(spec.NewID(), eth1Creds(withdraw), ids, testNetwork, owner, 0, amount)
	require.ErrorContains(t, err, "failed to verify RSA signature")
	require.Positive(t, proxy.count())
	proxy.armed.Store(false)
	dd, ks, proofs, err := clnt.StartDKG(spec.NewID(), eth1Creds(withdraw), ids, testNetwork, owner, 0, amount)
	require.NoError(t, err, "control: the unarmed proxy passes the results through")
	require.NoError(t, validator.ValidateResults([]*wire.DepositDataCLI{dd}, ks, [][]*wire.SignedProof{proofs}, 1, owner, 0, withdraw))
	specProofs := toSpecSignedProofs(proofs)

	// resign
	rMsg, err := clnt.ConstructResignMessage(ids, specProofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(withdraw), owner, 1, amount, specProofs)
	require.NoError(t, err)
	before := proxy.count()
	proxy.armed.Store(true)
	_, _, _, err = executeResign(t, clnt, []*wire.ResignMessage{rMsg}, sk)
	require.ErrorContains(t, err, "failed to verify RSA signature")
	require.Greater(t, proxy.count(), before)
	proxy.armed.Store(false)
	_, _, _, err = executeResign(t, clnt, []*wire.ResignMessage{rMsg}, sk)
	require.NoError(t, err, "control")

	// reshare, with the proxied operator in the new committee
	shMsg, err := clnt.ConstructReshareMessage(ids, []uint64{11, 33, 44, 55}, specProofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(withdraw), owner, 2, amount, specProofs)
	require.NoError(t, err)
	before = proxy.count()
	proxy.armed.Store(true)
	_, _, _, err = executeReshare(t, clnt, []*wire.ReshareMessage{shMsg}, sk)
	require.ErrorContains(t, err, "failed to verify RSA signature")
	require.Greater(t, proxy.count(), before)
	proxy.armed.Store(false)
	_, _, _, err = executeReshare(t, clnt, []*wire.ReshareMessage{shMsg}, sk)
	require.NoError(t, err, "control")
}
