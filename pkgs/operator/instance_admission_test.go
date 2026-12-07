package operator

// An instance identifier admits one creation at a time. Copies of the same authenticated request
// that arrive together create one instance; the others are refused as duplicates and leave nothing
// behind. The instance, its creation time and its ceremony context are held together, bound to the
// same instance, and leave together when the instance fails to start, expires or is replaced.

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// sameRequestCopies is how many copies of one request arrive at once.
const sameRequestCopies = 8

// admissionRequest is one authenticated request and the instance identifier it names.
type admissionRequest struct {
	id   InstanceID
	call func() error
}

// initForCommittee is an init for a committee of n operators led by this operator.
func (e *ingressEnv) initForCommittee(t *testing.T, n int) *spec.Init {
	t.Helper()
	init := e.initMessage(hoodiDeployment)
	init.Operators = append([]*spec.Operator{e.self()}, e.foreign[:n-1]...)
	init.T = committeeThreshold(t, n)
	return init
}

// reshareIntoCommittee moves a committee of n other operators to a committee of n operators led
// by this one, which holds no old share.
func (e *ingressEnv) reshareIntoCommittee(t *testing.T, n int) *wire.ReshareMessage {
	t.Helper()
	require.LessOrEqual(t, n, len(e.foreign))
	validatorPK := blsSharePubKey(t)
	proofs := make([]*spec.SignedProof, 0, n)
	for range e.foreign[:n] {
		p := &spec.Proof{ValidatorPubKey: validatorPK, EncryptedShare: bytesRepeat(0x01, 256), SharePubKey: blsSharePubKey(t), Owner: contractOwner}
		proofs = append(proofs, &spec.SignedProof{Proof: p, Signature: bytesRepeat(0x00, 256)})
	}
	thr := committeeThreshold(t, n)
	return &wire.ReshareMessage{
		Reshare: &spec.Reshare{
			ValidatorPubKey:       validatorPK,
			OldOperators:          e.foreign[:n],
			NewOperators:          append([]*spec.Operator{e.self()}, e.foreign[:n-1]...),
			OldT:                  thr,
			NewT:                  thr,
			Fork:                  hoodiDeployment.fork,
			WithdrawalCredentials: eth1Creds(),
			Owner:                 contractOwner,
			Nonce:                 1,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               hoodiDeployment.chainID,
			ContractAddress:       hoodiDeployment.contract,
		},
		Proofs: proofs,
	}
}

func (e *ingressEnv) initiatorPub(t *testing.T) []byte {
	t.Helper()
	pub, err := spec_crypto.EncodeRSAPublicKey(&e.initKey.PublicKey)
	require.NoError(t, err)
	return pub
}

// newAdmissionEnv is an operator whose node is safe for concurrent requests.
func newAdmissionEnv(t *testing.T) *ingressEnv {
	t.Helper()
	e := newIngressEnv(t, true, nil)
	e.swtch.EthClient = approvingNode()
	return e
}

// admissionRequests builds one signed request of each operation for a committee of n.
func admissionRequests(t *testing.T, e *ingressEnv, n int) map[string]admissionRequest {
	t.Helper()
	out := map[string]admissionRequest{}

	init := e.initForCommittee(t, n)
	it, ip, is := e.signedTransport(t, wire.InitMessageType, init, e.version)
	initID, err := utils.GetInstanceIDfromMsg(init, it.Identifier, ip)
	require.NoError(t, err)
	out["init"] = admissionRequest{id: initID, call: func() error {
		_, err := e.swtch.InitInstance(it.Identifier, it, ip, is)
		return err
	}}

	resign := e.resignForCommittee(t, hoodiDeployment, n)
	rt, rp, rs := e.signedTransport(t, wire.SignedResignMessageType, &wire.SignedResign{Messages: []*wire.ResignMessage{resign}, Signature: contractOwnerSig}, e.version)
	resignID, err := utils.GetInstanceIDfromMsg(resign, rt.Identifier, e.initiatorPub(t))
	require.NoError(t, err)
	out["resign"] = admissionRequest{id: resignID, call: func() error {
		_, err := e.swtch.HandleInstanceOperation(rt.Identifier, rt, rp, rs, "resign")
		return err
	}}

	reshare := e.reshareIntoCommittee(t, n)
	ht, hp, hs := e.signedTransport(t, wire.SignedReshareMessageType, &wire.SignedReshare{Messages: []*wire.ReshareMessage{reshare}, Signature: contractOwnerSig}, e.version)
	reshareID, err := utils.GetInstanceIDfromMsg(reshare, ht.Identifier, e.initiatorPub(t))
	require.NoError(t, err)
	out["reshare"] = admissionRequest{id: reshareID, call: func() error {
		_, err := e.swtch.HandleInstanceOperation(ht.Identifier, ht, hp, hs, "reshare")
		return err
	}}
	return out
}

// requireHeldTogether checks that the switch holds exactly the instances ids, each with its
// creation time and a ceremony context bound to that same instance, and returns them.
func requireHeldTogether(t *testing.T, s *Switch, ids ...InstanceID) map[InstanceID]Instance {
	t.Helper()
	s.Mtx.RLock()
	defer s.Mtx.RUnlock()
	require.Len(t, s.Instances, len(ids), "instances")
	require.Len(t, s.InstanceInitTime, len(ids), "creation times")
	require.Len(t, s.ceremonies, len(ids), "ceremony contexts")
	out := map[InstanceID]Instance{}
	for _, id := range ids {
		inst, ok := s.Instances[id]
		require.True(t, ok, "the instance is held")
		_, ok = s.InstanceInitTime[id]
		require.True(t, ok, "its creation time is held")
		b, ok := s.ceremonies[id]
		require.True(t, ok, "its ceremony context is held")
		require.True(t, b.inst == inst, "the ceremony context is bound to the held instance")
		out[id] = inst
	}
	return out
}

func TestSameInstanceIDAdmittedOnce(t *testing.T) {
	for _, n := range []int{4, 7} {
		for _, op := range []string{"init", "resign", "reshare"} {
			t.Run(fmt.Sprintf("%s/n_%d", op, n), func(t *testing.T) {
				e := newAdmissionEnv(t)
				req := admissionRequests(t, e, n)[op]
				errs := make([]error, sameRequestCopies)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i := range errs {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						<-start
						errs[i] = req.call()
					}(i)
				}
				close(start)
				wg.Wait()
				admitted := 0
				for _, err := range errs {
					if err == nil {
						admitted++
						continue
					}
					require.True(t, errors.Is(err, utils.ErrAlreadyExists), "a copy is refused as a duplicate: %v", err)
				}
				require.Equal(t, 1, admitted, "exactly one copy is admitted")
				requireHeldTogether(t, e.swtch, req.id)
				// a later copy is still a duplicate while the instance lives
				require.ErrorIs(t, req.call(), utils.ErrAlreadyExists)
				requireHeldTogether(t, e.swtch, req.id)
			})
		}
	}
}

// A creation that fails after it was admitted leaves nothing under its identifier, so the same
// request can start the instance afterwards.
func TestFailedCreationReleasesInstanceID(t *testing.T) {
	for _, op := range []string{"init", "resign", "reshare"} {
		t.Run(op, func(t *testing.T) {
			e := newAdmissionEnv(t)
			req := admissionRequests(t, e, 4)[op]
			// the operator ID check in the creation fails after admission
			e.swtch.OperatorID = e.opID + 100
			err := req.call()
			require.ErrorContains(t, err, "wrong operator ID")
			requireHeldTogether(t, e.swtch)
			e.swtch.OperatorID = e.opID
			require.NoError(t, req.call(), "the same request starts the instance afterwards")
			requireHeldTogether(t, e.swtch, req.id)
		})
	}
}

// expire makes the instance under id older than an instance may live.
func expire(s *Switch, id InstanceID) {
	s.Mtx.Lock()
	defer s.Mtx.Unlock()
	s.InstanceInitTime[id] = time.Now().Add(-2 * MaxInstanceTime)
}

// signedResult is a result message for instance id, signed by the initiator that started it.
func signedResult(t *testing.T, key *rsa.PrivateKey, version []byte, id InstanceID, ops []*spec.Operator) *wire.SignedTransport {
	t.Helper()
	rd := &wire.ResultData{Operators: ops, Identifier: id, DepositData: []byte("{}"), KeysharesData: []byte("{}"), Proofs: []byte("[]")}
	data, err := rd.MarshalSSZ()
	require.NoError(t, err)
	tr := &wire.Transport{Type: wire.ResultMessageType, Identifier: id, Data: data, Version: version}
	b, err := tr.MarshalSSZ()
	require.NoError(t, err)
	sig, err := spec_crypto.SignRSA(key, b)
	require.NoError(t, err)
	pub, err := spec_crypto.EncodeRSAPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return &wire.SignedTransport{Message: tr, Signer: pub, Signature: sig}
}

// An instance that expired is replaced whole by the next request under its identifier, and
// removed whole by the cleanup: no ceremony context of the old instance remains, and a result
// message for a removed instance stores nothing.
func TestExpiredInstanceLeavesWhole(t *testing.T) {
	for _, op := range []string{"init", "resign", "reshare"} {
		t.Run(op, func(t *testing.T) {
			e := newAdmissionEnv(t)
			req := admissionRequests(t, e, 4)[op]
			require.NoError(t, req.call())
			old := requireHeldTogether(t, e.swtch, req.id)[req.id]

			// replacement
			expire(e.swtch, req.id)
			require.NoError(t, req.call(), "an expired instance is replaced")
			replaced := requireHeldTogether(t, e.swtch, req.id)[req.id]
			require.False(t, replaced == old, "a new instance")
			e.swtch.Mtx.RLock()
			for _, b := range e.swtch.ceremonies {
				require.False(t, b.inst == old, "no ceremony context of the old instance remains")
			}
			e.swtch.Mtx.RUnlock()

			// cleanup
			expire(e.swtch, req.id)
			e.swtch.Mtx.Lock()
			removed := e.swtch.cleanInstances()
			e.swtch.Mtx.Unlock()
			require.Equal(t, 1, removed)
			requireHeldTogether(t, e.swtch)

			out := t.TempDir()
			msg := signedResult(t, e.initKey, e.version, req.id, []*spec.Operator{e.self()})
			require.ErrorIs(t, e.swtch.SaveResultData(msg, out), utils.ErrMissingInstance)
			entries, err := os.ReadDir(out)
			require.NoError(t, err)
			require.Empty(t, entries, "nothing stored")

			// the identifier is free again
			require.NoError(t, req.call())
			requireHeldTogether(t, e.swtch, req.id)
		})
	}
}
