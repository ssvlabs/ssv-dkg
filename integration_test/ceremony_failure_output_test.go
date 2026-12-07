package integration_test

// When an operator of the committee is missing, fails or returns a result whose share proof or
// share key is wrong, the ceremony fails for that validator: the initiator returns no output,
// sends nothing to /results and no operator stores anything. A valid ceremony runs before and
// after each failure on the same operators.

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

// wrongShareProof replaces a result's share proof with another valid signature of that operator,
// its partial deposit signature: a valid group element that does not prove the share.
func wrongShareProof(t *testing.T, r *spec.Result) {
	require.Len(t, r.DepositPartialSignature, 96)
	copy(r.SharePoP[:], r.DepositPartialSignature)
}

// foreignShareKey replaces a result with one an operator builds honestly for a share key that
// is not on the committee's polynomial: every signature in it verifies, the share keys do not
// reconstruct the validator key.
func foreignShareKey(e *outputEnv, id uint64, init *spec.Init) func(t *testing.T, r *spec.Result) {
	return func(t *testing.T, r *spec.Result) {
		share := &bls.SecretKey{}
		share.SetByCSPRNG()
		res, err := spec.BuildResult(id, r.RequestID, share, e.byID[id].PrivKey, r.SignedProof.Proof.ValidatorPubKey, init.Owner,
			init.WithdrawalCredentials, init.Fork, init.Nonce, phase0.Gwei(outputAmount), init.ChainID, init.ContractAddress)
		require.NoError(t, err)
		*r = *res
	}
}

type failureCase struct {
	name string
	// arm makes the fault and returns how to undo it; position picks the faulty operator.
	arm func(t *testing.T, e *outputEnv, x uint64) func()
	// wantErr are texts the error must hold; refusedOperator says the error names the faulty
	// operator.
	wantErr         []string
	refusedOperator bool
	// namesNoOperator says the error names no operator of the committee: the share keys alone do
	// not show which one is wrong.
	namesNoOperator bool
}

func downAt(t *testing.T, e *outputEnv, x uint64) func() {
	e.proxies[x].setDown(true)
	return func() { e.proxies[x].setDown(false) }
}

func alterResults(e *outputEnv, x uint64, pick func(int) bool, change func(t *testing.T, r *spec.Result)) func(t *testing.T, e *outputEnv, x uint64) func() {
	return func(t *testing.T, _ *outputEnv, _ uint64) func() {
		before := e.proxies[x].alteredCount()
		e.proxies[x].setAlter(resultRewriter(e.byID[x].PrivKey, pick, change))
		return func() {
			e.proxies[x].setAlter(nil)
			require.Greater(t, e.proxies[x].alteredCount(), before, "the spy altered a result")
		}
	}
}

func everyResult(int) bool { return true }

// runFailureCases runs control, fault, control for each case. run is one ceremony; it returns its
// error. Each fault must leave the initiator without output, every operator without a new
// /results request and without a new file.
func runFailureCases(t *testing.T, e *outputEnv, x uint64, run func(t *testing.T) error, cases []failureCase) {
	t.Helper()
	require.NoError(t, run(t), "control before")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sends, before := e.sendCounts(), e.snapshot(t)
			undo := c.arm(t, e, x)
			err := run(t)
			undo()
			require.Error(t, err)
			for _, s := range c.wantErr {
				require.ErrorContains(t, err, s)
			}
			if c.refusedOperator {
				require.ErrorContains(t, err, fmt.Sprintf("operator %d", x))
			}
			if c.namesNoOperator {
				for id := range e.byID {
					require.NotContains(t, err.Error(), fmt.Sprintf("operator %d", id))
				}
			}
			require.Equal(t, sends, e.sendCounts(), "nothing is sent to /results")
			e.requireNothingStored(t, before)
			require.NoError(t, run(t), "control after")
		})
	}
}

func TestFailedCeremonyWritesAndSendsNothing(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	rng := rand.New(rand.NewSource(outputSeed)) //nolint:gosec // fixed seed
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		pos := rng.Intn(n) // the faulty operator, among the operators of every committee below
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			e := newOutputEnv(t, all[:n+1], hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			ids := all[:n]
			oldIDs, newIDs := reshareCommittees(all, n)
			x := all[1+pos%(n-1)] // in the init committee and in the new reshare committee
			nonce := uint64(0)
			initRun := func(t *testing.T) error {
				nonce++
				_, err := e.runInit(t, ids, testNetwork, nonce)
				return err
			}
			init := &spec.Init{Owner: e.owner, Nonce: 0, WithdrawalCredentials: eth1Creds(e.withdraw), Fork: testNetwork.ForkVersion(),
				ChainID: testNetwork.ChainID, ContractAddress: [20]byte(testNetwork.ContractAddress)}
			t.Run("init", func(t *testing.T) {
				runFailureCases(t, e, x, initRun, []failureCase{
					{name: "missing_operator", arm: downAt, wantErr: []string{"some new operators returned errors"}},
					{name: "wrong_share_proof", arm: alterResults(e, x, everyResult, wrongShareProof), wantErr: []string{"share proof"}, refusedOperator: true},
					{name: "share_key_off_polynomial", arm: func(t *testing.T, e *outputEnv, x uint64) func() {
						// the next ceremony's nonce is the one the foreign result signs for
						init.Nonce = nonce + 1
						return alterResults(e, x, everyResult, foreignShareKey(e, x, init))(t, e, x)
					}, namesNoOperator: true},
				})
			})
			v, err := e.runInit(t, ids, testNetwork, 1000)
			require.NoError(t, err)
			proofs := [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}
			resignRun := func(t *testing.T) error {
				nonce++
				_, err := e.runResign(t, sk, e.resignMessages(t, ids, testNetwork, proofs, []uint64{nonce}, outputAmount))
				return err
			}
			t.Run("resign", func(t *testing.T) {
				runFailureCases(t, e, x, resignRun, []failureCase{
					{name: "missing_operator", arm: downAt},
					{name: "wrong_share_proof", arm: alterResults(e, x, everyResult, wrongShareProof), wantErr: []string{"share proof"}, refusedOperator: true},
				})
			})
			old := proofs
			if len(oldIDs) != len(ids) {
				v, err := e.runInit(t, oldIDs, testNetwork, 1001)
				require.NoError(t, err)
				old = [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}
			}
			reshareRun := func(t *testing.T) error {
				nonce++
				_, err := e.runReshare(t, sk, e.reshareMessages(t, oldIDs, newIDs, testNetwork, old, []uint64{nonce}, outputAmount))
				return err
			}
			t.Run("reshare", func(t *testing.T) {
				runFailureCases(t, e, x, reshareRun, []failureCase{
					{name: "missing_new_operator", arm: func(t *testing.T, e *outputEnv, _ uint64) func() { return downAt(t, e, newIDs[len(newIDs)-1]) }},
					{name: "wrong_share_proof", arm: alterResults(e, x, everyResult, wrongShareProof), wantErr: []string{"share proof"}, refusedOperator: true},
				})
			})
		})
	}
}

// In a batch, one validator whose result fails stops the batch before any result is sent: no
// validator of the batch is sent to /results or stored.
func TestFailedBatchValidatorWritesAndSendsNothing(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(outputSeed)) //nolint:gosec // fixed seed
	ids, newIDs := []uint64{11, 22, 33, 44}, []uint64{22, 33, 44, 55}
	sk := newOwnerKey(t)
	e := newOutputEnv(t, []uint64{11, 22, 33, 44, 55}, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
	x := ids[1+rng.Intn(3)]
	const count = 3
	var inits []*validatorOutput
	for i := 0; i < count; i++ {
		v, err := e.runInit(t, ids, testNetwork, uint64(i)) //nolint:gosec // small count
		require.NoError(t, err)
		inits = append(inits, v)
	}
	proofs := specProofsOf(inits)
	nonce := uint64(100)
	batch := func(op string) func(t *testing.T) error {
		return func(t *testing.T) error {
			nonce += count
			nonces := consecutive(nonce, count)
			var err error
			if op == "resign" {
				_, err = e.runResign(t, sk, e.resignMessages(t, ids, testNetwork, proofs, nonces, outputAmount))
			} else {
				_, err = e.runReshare(t, sk, e.reshareMessages(t, ids, newIDs, testNetwork, proofs, nonces, outputAmount))
			}
			return err
		}
	}
	// The altered validator takes every position of the batch, the last one included: a result that
	// fails after valid ones still stops the batch before any of them is sent. Operator x's results
	// are counted in the order they pass the spy (one response for a resign batch, one response per
	// validator for a reshare batch), which is the order of the batch.
	var cases []failureCase
	for bad := 0; bad < count; bad++ {
		bad := bad
		cases = append(cases, failureCase{name: fmt.Sprintf("validator_%d_wrong_share_proof", bad),
			arm: func(t *testing.T, e *outputEnv, x uint64) func() {
				var mu sync.Mutex
				seen := 0
				nth := func(int) bool {
					mu.Lock()
					defer mu.Unlock()
					seen++
					return seen-1 == bad
				}
				return alterResults(e, x, nth, wrongShareProof)(t, e, x)
			}, wantErr: []string{"share proof"}, refusedOperator: true})
	}
	for _, op := range []string{"resign", "reshare"} {
		t.Run(op, func(t *testing.T) {
			runFailureCases(t, e, x, batch(op), cases)
		})
	}
}

// One validator of a bulk key generation fails: the command line runs one ceremony per validator,
// and the failed one sends and stores nothing while the others complete.
func TestFailedBulkInitValidatorSendsNothing(t *testing.T) {
	t.Parallel()
	sk := newOwnerKey(t)
	ids := []uint64{11, 22, 33, 44}
	e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
	x := ids[2]
	ok := func(nonce uint64) {
		sends, before := e.sendCounts(), e.snapshot(t)
		v, err := e.runInit(t, ids, testNetwork, nonce)
		require.NoError(t, err)
		requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{nonce}}, []*validatorOutput{v}, sends, before)
	}
	ok(65534)
	sends, before := e.sendCounts(), e.snapshot(t)
	undo := alterResults(e, x, everyResult, wrongShareProof)(t, e, x)
	_, err := e.runInit(t, ids, testNetwork, 65535)
	undo()
	require.ErrorContains(t, err, fmt.Sprintf("operator %d", x))
	require.Equal(t, sends, e.sendCounts(), "nothing is sent for the failed validator")
	e.requireNothingStored(t, before)
	ok(65536)
}
