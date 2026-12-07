package integration_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// Version equality is enforced by each operator at its own ingress: an operator on another
// version refuses the initiator's message before any instance or decryption. The initiator
// counts such a refusal from an operator that is only in the old committee as a missing old
// response under the old threshold, like any other failure of an old-only member, so the
// operator being removed cannot stop a reshare by itself. Every member of the new committee
// must still succeed.

// spyResponse is one request an operator served and what it answered.
type spyResponse struct {
	path   string
	status int
	errMsg string
}

// operatorSpy wraps an operator's routes and records every request, its response and any panic
// the operator raised while serving it.
type operatorSpy struct {
	next      http.Handler
	mu        sync.Mutex
	panics    int
	responses []spyResponse
}

func (s *operatorSpy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	panicked := false
	func() {
		defer func() {
			if p := recover(); p != nil {
				panicked = true
			}
		}()
		s.next.ServeHTTP(rec, r)
	}()
	status := rec.Code
	if panicked {
		status = http.StatusInternalServerError
	}
	resp := spyResponse{path: r.URL.Path, status: status}
	if status >= 300 && !panicked {
		if msg, err := wire.ParseAsError(rec.Body.Bytes()); err == nil {
			resp.errMsg = msg
		}
	}
	s.mu.Lock()
	if panicked {
		s.panics++
	}
	s.responses = append(s.responses, resp)
	s.mu.Unlock()
	if panicked {
		http.Error(w, "operator panicked", http.StatusInternalServerError)
		return
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

func (s *operatorSpy) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.panics = 0
	s.responses = nil
}

func (s *operatorSpy) snapshot() (int, []spyResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.panics, append([]spyResponse(nil), s.responses...)
}

// newSpiedCeremonyEnv is newCeremonyEnv with every operator served through a spy.
func newSpiedCeremonyEnv(t *testing.T, ids []uint64) (*ceremonyEnv, map[uint64]*operatorSpy) {
	t.Helper()
	spies := map[uint64]*operatorSpy{}
	byID := map[uint64]*test_utils.TestOperator{}
	var servers []*test_utils.TestOperator
	var ops wire.OperatorsCLI
	for _, id := range ids {
		srv := test_utils.CreateTestOperator(t, id, testVersion, operatorCert, operatorKey, hoodiNode())
		srv.HttpSrv.Close()
		spy := &operatorSpy{next: srv.Srv.Router}
		hs, err := test_utils.NewLocalHTTPSTestServer(spy, operatorCert, operatorKey)
		require.NoError(t, err)
		srv.HttpSrv = hs
		spies[id] = spy
		byID[id] = srv
		servers = append(servers, srv)
		ops = append(ops, wire.OperatorCLI{Addr: hs.URL, ID: id, PubKey: &srv.PrivKey.PublicKey})
	}
	t.Cleanup(func() {
		for _, srv := range servers {
			srv.HttpSrv.Close()
		}
	})
	clnt, err := initiator.New(ops, zap.L().Named("integration-tests"), testVersion, rootCert, false)
	require.NoError(t, err)
	sk, err := eth_crypto.GenerateKey()
	require.NoError(t, err)
	return &ceremonyEnv{servers: servers, byID: byID, ops: ops, clnt: clnt, sk: sk, owner: eth_crypto.PubkeyToAddress(sk.PublicKey), withdraw: newEthAddress(t)}, spies
}

// operatorInstanceIDs returns the IDs of the instances an operator holds.
func operatorInstanceIDs(srv *test_utils.TestOperator) map[[24]byte]bool {
	srv.Srv.State.Mtx.RLock()
	defer srv.Srv.State.Mtx.RUnlock()
	out := map[[24]byte]bool{}
	for id := range srv.Srv.State.Instances {
		out[id] = true
	}
	return out
}

func TestReshareOldOnlyMemberOnOtherVersion(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	for _, n := range []int{4, 7} {
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			thr := map[int]int{4: 3, 7: 5}[n]
			// The committees reshare all[:n] to n operators; the first old members not in the
			// new committee are old-only. tolerated old-only members keep the old responses at
			// the threshold; one more falls below it.
			tolerated := n - thr
			oldIDs := all[:n]
			e, spies := newSpiedCeremonyEnv(t, all[:n+tolerated+1])
			proofs := e.initValidator(t, testNetwork, oldIDs)
			amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)
			nonce := uint64(0)
			reshare := func(t *testing.T, newIDs []uint64) ([]*wire.KeySharesCLI, error) {
				t.Helper()
				nonce++
				msg, err := e.clnt.ConstructReshareMessage(oldIDs, newIDs, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, nonce, amount, proofs)
				require.NoError(t, err)
				_, ks, _, err := executeReshare(t, e.clnt, []*wire.ReshareMessage{msg}, e.sk)
				return ks, err
			}
			requireReshares := func(t *testing.T, newIDs []uint64, when string) {
				t.Helper()
				ks, err := reshare(t, newIDs)
				require.NoError(t, err, "control %s", when)
				require.Len(t, ks, 1, "control %s", when)
			}
			// otherVersion puts operators on another version and takes their key away, so any
			// private work they reached would panic in the spy. It records the instances they
			// hold and returns the restore.
			before := map[uint64]map[[24]byte]bool{}
			otherVersion := func(ids []uint64) func() {
				for _, id := range ids {
					e.byID[id].Srv.State.Version = []byte("other.version")
					e.byID[id].Srv.State.PrivateKey = nil
					spies[id].reset()
					before[id] = operatorInstanceIDs(e.byID[id])
				}
				return func() {
					for _, id := range ids {
						e.byID[id].Srv.State.Version = []byte(testVersion)
						e.byID[id].Srv.State.PrivateKey = e.byID[id].PrivKey
					}
				}
			}
			// requireRefusedAtIngress checks that each operator answered the reshare request
			// once with its unmasked version error, received nothing after it, raised no panic
			// (no private key use) and created no instance.
			requireRefusedAtIngress := func(t *testing.T, ids []uint64) {
				t.Helper()
				for _, id := range ids {
					panics, resps := spies[id].snapshot()
					require.Zero(t, panics, "operator %d reached private work", id)
					require.Len(t, resps, 1, "operator %d: requests %+v", id, resps)
					require.Equal(t, "/reshare", resps[0].path, "operator %d", id)
					require.Equal(t, http.StatusBadRequest, resps[0].status, "operator %d", id)
					require.True(t, strings.HasPrefix(resps[0].errMsg, "wrong version"), "operator %d answered %q", id, resps[0].errMsg)
					for inst := range operatorInstanceIDs(e.byID[id]) {
						require.True(t, before[id][inst], "operator %d created instance %x", id, inst)
					}
				}
			}

			t.Run("old_only_member_within_threshold", func(t *testing.T) {
				newIDs := all[1 : n+1]
				off := []uint64{all[0]}
				requireReshares(t, newIDs, "before")
				restore := otherVersion(off)
				ks, err := reshare(t, newIDs)
				restore()
				require.NoError(t, err, "the remaining old members meet the threshold")
				require.Len(t, ks, 1)
				requireRefusedAtIngress(t, off)
				requireReshares(t, newIDs, "after")
			})

			t.Run("old_only_members_below_threshold", func(t *testing.T) {
				newIDs := all[tolerated+1 : n+tolerated+1]
				off := all[:tolerated+1]
				requireReshares(t, newIDs, "before")
				restore := otherVersion(off)
				ks, err := reshare(t, newIDs)
				restore()
				require.Error(t, err)
				require.Nil(t, ks)
				for _, id := range off {
					require.ErrorContains(t, err, fmt.Sprintf("operator %d failed: wrong version", id))
				}
				requireRefusedAtIngress(t, off)
				require.ErrorContains(t, err, fmt.Sprintf("less than threshold of operators replied: threshold %d", thr))
				requireReshares(t, newIDs, "after")
			})

			t.Run("new_member_on_other_version", func(t *testing.T) {
				newIDs := all[1 : n+1]
				off := []uint64{all[n]}
				requireReshares(t, newIDs, "before")
				restore := otherVersion(off)
				ks, err := reshare(t, newIDs)
				restore()
				require.Error(t, err)
				require.Nil(t, ks)
				require.ErrorContains(t, err, fmt.Sprintf("operator %d failed: wrong version", all[n]))
				requireRefusedAtIngress(t, off)
				requireReshares(t, newIDs, "after")
			})
		})
	}
}
