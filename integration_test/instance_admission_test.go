package integration_test

// One request admits one instance. When copies of the same authenticated init, resign or reshare
// request reach an operator at once, the operator admits exactly one of them and refuses every
// other copy as a duplicate; the admitted ceremony completes and its result is stored. An instance
// that expired and was replaced under the same identifier no longer accepts its old result.

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/ssv-dkg/pkgs/consts"
	"github.com/ssvlabs/ssv-dkg/pkgs/operator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
)

// sameRequestCopies is how many copies of one request reach the operator at once.
const sameRequestCopies = 8

// fanResponse is what the operator answered one copy of a request.
type fanResponse struct {
	status int
	body   []byte
}

// fanProxy forwards every request to one operator. A request to the armed path is sent to the
// operator as sameRequestCopies identical copies at once, and the initiator gets the answer to an
// admitted copy.
type fanProxy struct {
	target string
	srv    *httptest.Server
	mu     sync.Mutex
	path   string
	rounds [][]fanResponse
}

func newFanProxy(t *testing.T, target string) *fanProxy {
	t.Helper()
	p := &fanProxy{target: target}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // forwards to a local test operator
	post := func(path string, body []byte) fanResponse {
		resp, err := client.Post(target+path, "application/json", bytes.NewReader(body))
		if err != nil {
			return fanResponse{status: http.StatusBadGateway, body: []byte(err.Error())}
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return fanResponse{status: resp.StatusCode, body: out}
	}
	srv, err := test_utils.NewLocalHTTPSTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		armed := p.path != "" && r.URL.Path == p.path
		p.mu.Unlock()
		if !armed {
			res := post(r.URL.Path, body)
			w.WriteHeader(res.status)
			_, _ = w.Write(res.body)
			return
		}
		round := make([]fanResponse, sameRequestCopies)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range round {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				round[i] = post(r.URL.Path, body)
			}(i)
		}
		close(start)
		wg.Wait()
		p.mu.Lock()
		p.rounds = append(p.rounds, round)
		p.mu.Unlock()
		answer := round[0]
		for _, res := range round {
			if res.status == http.StatusOK {
				answer = res
				break
			}
		}
		w.WriteHeader(answer.status)
		_, _ = w.Write(answer.body)
	}), operatorCert, operatorKey)
	require.NoError(t, err)
	p.srv = srv
	t.Cleanup(srv.Close)
	return p
}

// arm makes the proxy send copies of every request to path; "" disarms it. It returns the rounds
// recorded since the previous call.
func (p *fanProxy) arm(path string) [][]fanResponse {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.path = path
	out := p.rounds
	p.rounds = nil
	return out
}

// newFanEnv starts operators ids on a Hoodi node; the operator at position xi is reached through
// a fan proxy (behind the usual spy).
func newFanEnv(t *testing.T, ids []uint64, xi int, owner [20]byte) (*outputEnv, *fanProxy, uint64) {
	t.Helper()
	servers, _ := createOperatorsWithIDs(t, ids, testVersion, hoodiNode())
	real := servers[xi]
	t.Cleanup(real.HttpSrv.Close)
	fan := newFanProxy(t, real.HttpSrv.URL)
	front := *real
	front.HttpSrv = fan.srv
	servers[xi] = &front
	return newOutputEnvWith(t, servers, owner), fan, real.ID
}

// liveInstance reports whether the operator holds an instance and its creation time under id.
func liveInstance(s *operator.Switch, id [24]byte) (bool, bool) {
	s.Mtx.RLock()
	defer s.Mtx.RUnlock()
	_, inst := s.Instances[operator.InstanceID(id)]
	_, tm := s.InstanceInitTime[operator.InstanceID(id)]
	return inst, tm
}

func instanceCount(s *operator.Switch) (int, int) {
	s.Mtx.RLock()
	defer s.Mtx.RUnlock()
	return len(s.Instances), len(s.InstanceInitTime)
}

// requireAdmittedOnce runs one ceremony whose request to path reaches operator x as copies at
// once: exactly one copy is admitted, every other is refused as a duplicate, and the ceremony
// completes with its output stored at every operator, x included.
func requireAdmittedOnce(t *testing.T, e *outputEnv, fan *fanProxy, x uint64, path string, want *expectedOutput, run func(t *testing.T) ([]*validatorOutput, error)) {
	t.Helper()
	sx := e.byID[x].Srv.State
	instBefore, timeBefore := instanceCount(sx)
	sends, before := e.sendCounts(), e.snapshot(t)
	fan.arm(path)
	out, err := run(t)
	rounds := fan.arm("")
	require.Len(t, rounds, 1, "one request reached the operator")
	admitted := 0
	for _, res := range rounds[0] {
		if res.status == http.StatusOK {
			admitted++
			continue
		}
		require.Equal(t, http.StatusBadRequest, res.status)
		if path == "/"+consts.API_INIT_URL {
			require.Contains(t, string(res.body), utils.ErrAlreadyExists.Error(), "a copy is refused as a duplicate")
		}
	}
	require.Equal(t, 1, admitted, "exactly one copy is admitted")
	require.NoError(t, err, "the admitted ceremony completes")
	requireOutputCopies(t, e, want, out, sends, before)
	got := e.sendsSince(sends)[x]
	require.Len(t, got, len(out))
	for _, b := range got {
		r := decodeSentResult(t, x, b)
		inst, tm := liveInstance(sx, r.data.Identifier)
		require.True(t, inst, "the instance is held")
		require.True(t, tm, "its creation time is held")
	}
	instAfter, timeAfter := instanceCount(sx)
	require.Equal(t, instBefore+len(out), instAfter, "the refused copies left no instance")
	require.Equal(t, timeBefore+len(out), timeAfter, "the refused copies left no creation time")
}

func TestSameRequestAdmittedOnce(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	for _, n := range []int{4, 7} {
		n := n
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			e, fan, x := newFanEnv(t, all[:n+1], 1, eth_crypto.PubkeyToAddress(sk.PublicKey))
			ids := all[:n]
			nonce := uint64(40 + n) //nolint:gosec // n is a committee size, 4 or 7
			// the proofs resign and reshare take, from an init whose requests reach x once
			setup, err := e.runInit(t, ids, testNetwork, nonce+3)
			require.NoError(t, err)
			proofs := [][]*spec.SignedProof{toSpecSignedProofs(setup.proofs)}
			t.Run("init", func(t *testing.T) {
				want := &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{nonce}}
				requireAdmittedOnce(t, e, fan, x, "/"+consts.API_INIT_URL, want, func(t *testing.T) ([]*validatorOutput, error) {
					v, err := e.runInit(t, ids, testNetwork, nonce)
					if err != nil {
						return nil, err
					}
					return []*validatorOutput{v}, nil
				})
			})
			t.Run("resign", func(t *testing.T) {
				msgs := e.resignMessages(t, ids, testNetwork, proofs, []uint64{nonce + 1}, outputAmount)
				want := &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{nonce + 1}, validator: validatorKeys(proofs)}
				requireAdmittedOnce(t, e, fan, x, "/"+consts.API_RESIGN_URL, want, func(t *testing.T) ([]*validatorOutput, error) {
					return e.runResign(t, sk, msgs)
				})
			})
			t.Run("reshare", func(t *testing.T) {
				oldIDs, newIDs := reshareCommittees(all, n)
				msgs := e.reshareMessages(t, oldIDs, newIDs, testNetwork, proofs, []uint64{nonce + 2}, outputAmount)
				want := &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, newIDs), nonces: []uint64{nonce + 2}, validator: validatorKeys(proofs)}
				requireAdmittedOnce(t, e, fan, x, "/"+consts.API_RESHARE_URL, want, func(t *testing.T) ([]*validatorOutput, error) {
					return e.runReshare(t, sk, msgs)
				})
			})
		})
	}
}

// expireInstance makes the instance under id look older than an instance may live.
func expireInstance(s *operator.Switch, id [24]byte) {
	s.Mtx.Lock()
	defer s.Mtx.Unlock()
	s.InstanceInitTime[operator.InstanceID(id)] = time.Now().Add(-2 * operator.MaxInstanceTime)
}

// An instance that expired and was replaced by a new ceremony under the same identifier no longer
// stores its old result: the operator refuses it as it refuses any other, and stores nothing.
func TestReplacedInstanceRefusesOldResult(t *testing.T) {
	t.Parallel()
	ids := []uint64{11, 22, 33, 44}
	sk := newOwnerKey(t)
	e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
	x := ids[2]
	srv := e.byID[x]
	clnt := e.newInitiator(t)
	reqID := spec.NewID()
	ceremony := func(t *testing.T) *sentResult {
		t.Helper()
		sends := e.sendCounts()
		_, _, _, err := clnt.StartDKG(reqID, eth1Creds(e.withdraw), ids, testNetwork, e.owner, 3, outputAmount)
		require.NoError(t, err)
		got := e.sendsSince(sends)[x]
		require.Len(t, got, 1)
		return decodeSentResult(t, x, got[0])
	}
	send := func(t *testing.T, body []byte) error {
		t.Helper()
		_, errs := clnt.SendToAll(consts.API_RESULTS_URL, body, []*spec.Operator{{ID: x}})
		return errs[x]
	}
	old := ceremony(t)
	require.NoError(t, send(t, old.body), "control: a repeated valid result of a live instance is stored again")

	for _, s := range e.servers {
		expireInstance(s.Srv.State, old.data.Identifier)
	}
	replaced := ceremony(t)
	require.Equal(t, old.data.Identifier, replaced.data.Identifier, "the new ceremony has the same identifier")
	require.NotEqual(t, sharesDataOfResult(t, old.data), sharesDataOfResult(t, replaced.data))

	before := snapshotDir(t, srv.Srv.OutputPath)
	err := send(t, old.body)
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "failed to write results"), "the refusal is masked: %v", err)
	require.Equal(t, before, snapshotDir(t, srv.Srv.OutputPath), "nothing stored")
	require.NoError(t, send(t, replaced.body), "control: the new instance's result is stored")
}
