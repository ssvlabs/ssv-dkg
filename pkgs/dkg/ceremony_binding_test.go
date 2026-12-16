package dkg

// Tests of what an operator signs at the end of a ceremony.
//
// The invariants under test: an operator signs a share proof of possession only for the validator key
// and share that its own ceremony output holds (its own distributed key generation, its own
// resharing, or the share in its own RSA-signed ceremony proof that it decrypted and checked), and
// only for the deployment bound to its instance when the instance was created.

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	kyber_bls "github.com/drand/kyber-bls12381"
	kyber_share "github.com/drand/kyber/share"
	kyber_dkg "github.com/drand/kyber/share/dkg"
	"github.com/drand/kyber/util/random"
	"github.com/ethereum/go-ethereum/common"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

const bindingSeed = int64(65537)

var bindingSizes = []int{4, 7, 10, 13}

func thresholdFor(n int) int { return n - (n-1)/3 }

func mustNetwork(t *testing.T, name string) crypto.Network {
	t.Helper()
	n, err := crypto.ResolveNetwork(name)
	require.NoError(t, err)
	return n
}

// seededIDs returns n distinct operator IDs in ascending order, drawn with rng.
func seededIDs(rng *rand.Rand, n int) []uint64 {
	seen := map[uint64]bool{}
	var ids []uint64
	for len(ids) < n {
		id := uint64(rng.Intn(200) + 1) //nolint:gosec // small test values
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// ---- a real in-process init ceremony ----

type initCeremony struct {
	t       *testing.T
	rng     *rand.Rand
	order   []uint64
	owners  map[uint64]*LocalOwner
	keys    map[uint64]*rsa.PrivateKey
	ops     []*spec.Operator
	mu      sync.Mutex
	outputs map[uint64][]*spec.Result // by sending operator
	errors  map[uint64]int            // error messages by sending operator
}

func newInitCeremony(t *testing.T, rng *rand.Rand, ids []uint64, network crypto.Network) *initCeremony {
	t.Helper()
	c := &initCeremony{
		t:       t,
		rng:     rng,
		owners:  map[uint64]*LocalOwner{},
		keys:    map[uint64]*rsa.PrivateKey{},
		outputs: map[uint64][]*spec.Result{},
		errors:  map[uint64]int{},
	}
	for _, id := range ids {
		pv, pk, err := spec_crypto.GenerateRSAKeys()
		require.NoError(t, err)
		enc, err := spec_crypto.EncodeRSAPublicKey(pk)
		require.NoError(t, err)
		c.keys[id] = pv
		c.ops = append(c.ops, &spec.Operator{ID: id, PubKey: enc})
	}
	for _, id := range ids {
		id := id
		pv := c.keys[id]
		c.owners[id] = New(&OwnerOpts{
			Logger:            zap.NewNop(),
			ID:                id,
			BroadcastF:        func(b []byte) error { return c.deliver(id, b) },
			Suite:             kyber_bls.NewBLS12381Suite(),
			Signer:            crypto.RSASigner(pv),
			EncryptFunc:       func(d []byte) ([]byte, error) { return spec_crypto.Encrypt(&pv.PublicKey, d) },
			DecryptFunc:       func(d []byte) ([]byte, error) { return spec_crypto.Decrypt(pv, d) },
			OperatorSecretKey: pv,
			Version:           []byte("test.version"),
			Network:           network,
		})
	}
	// the order messages are delivered in is a seeded permutation of the committee
	for _, i := range rng.Perm(len(ids)) {
		c.order = append(c.order, ids[i])
	}
	return c
}

func (c *initCeremony) deliver(from uint64, data []byte) error {
	st := &wire.SignedTransport{}
	if err := st.UnmarshalSSZ(data); err != nil {
		return err
	}
	switch st.Message.Type {
	case wire.OutputMessageType:
		res := &spec.Result{}
		if err := res.UnmarshalSSZ(st.Message.Data); err != nil {
			return err
		}
		c.mu.Lock()
		c.outputs[from] = append(c.outputs[from], res)
		c.mu.Unlock()
		return nil
	case wire.ErrorMessageType:
		c.mu.Lock()
		c.errors[from]++
		c.mu.Unlock()
		return nil
	}
	for _, id := range c.order {
		if err := c.owners[id].Process(st, c.ops); err != nil {
			return err
		}
	}
	return nil
}

// run starts every operator's instance with init and waits until each one has finished.
func (c *initCeremony) run(reqID [24]byte, init *spec.Init) {
	c.t.Helper()
	exch := map[uint64]*wire.Transport{}
	for _, id := range c.order {
		ts, err := c.owners[id].Init(reqID, init)
		require.NoError(c.t, err)
		exch[id] = ts
	}
	for _, id := range c.order {
		require.NoError(c.t, c.owners[id].Broadcast(exch[id]))
	}
	for _, id := range c.order {
		select {
		case <-c.owners[id].done:
		case <-time.After(60 * time.Second):
			c.t.Fatalf("operator %d did not finish", id)
		}
	}
}

func (c *initCeremony) results() []*spec.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*spec.Result
	for _, id := range c.order {
		out = append(out, c.outputs[id]...)
	}
	return out
}

func testInit(ops []*spec.Operator, network crypto.Network, owner common.Address, nonce uint64) *spec.Init {
	return &spec.Init{
		Operators:             ops,
		T:                     uint64(thresholdFor(len(ops))), //nolint:gosec // small test values
		WithdrawalCredentials: spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, owner),
		Fork:                  network.ForkVersion(),
		Owner:                 owner,
		Nonce:                 nonce,
		Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
		ChainID:               network.ChainID,
		ContractAddress:       [20]byte(network.ContractAddress),
	}
}

func validateInitResults(init *spec.Init, reqID [24]byte, chainID uint64, contract [20]byte, results []*spec.Result) ([]byte, error) {
	if len(results) == 0 {
		return nil, errors.New("no results")
	}
	validatorPK := results[0].SignedProof.Proof.ValidatorPubKey
	_, _, _, sharesData, err := spec.ValidateResults(init.Operators, init.WithdrawalCredentials, validatorPK, init.Fork, init.Owner, init.Nonce, phase0.Gwei(init.Amount), reqID, chainID, contract, results)
	return sharesData, err
}

// Every operator of an init returns exactly one result, the full committee's results verify for the
// deployment of the request, and they verify for no other deployment.
func TestPostDKGSignsOwnCeremonyOutput(t *testing.T) {
	rng := rand.New(rand.NewSource(bindingSeed)) //nolint:gosec // fixed seed
	for _, n := range bindingSizes {
		for _, name := range []string{"hoodi", "hoodi-stage"} {
			ids := seededIDs(rng, n)
			t.Run(fmt.Sprintf("%d/%s", n, name), func(t *testing.T) {
				network := mustNetwork(t, name)
				other := mustNetwork(t, map[string]string{"hoodi": "hoodi-stage", "hoodi-stage": "hoodi"}[name])
				c := newInitCeremony(t, rng, ids, network)
				owner := common.HexToAddress("0x9732188A963470668C5c2DA5F889F44394a2Ad95")
				init := testInit(c.ops, network, owner, 65537)
				reqID := spec.NewID()
				c.run(reqID, init)

				results := c.results()
				require.Len(t, results, n, "one result from every operator")
				for _, id := range ids {
					require.Len(t, c.outputs[id], 1, "operator %d", id)
					require.Equal(t, id, c.outputs[id][0].OperatorID)
					require.Zero(t, c.errors[id])
					require.Equal(t, network, c.owners[id].Network())
				}

				sharesData, err := validateInitResults(init, reqID, network.ChainID, [20]byte(network.ContractAddress), results)
				require.NoError(t, err)
				require.Len(t, sharesData, 96+400*n)

				// the same results do not verify for the other Hoodi deployment, or for another chain
				_, err = validateInitResults(init, reqID, other.ChainID, [20]byte(other.ContractAddress), results)
				require.Error(t, err)
				_, err = validateInitResults(init, reqID, 1, [20]byte(network.ContractAddress), results)
				require.Error(t, err)
			})
		}
	}
}

// An instance is bound to the deployment it was created for. A message for another deployment, or
// an instance created without one, is refused before the operator generates any key material.
func TestInstanceRefusesMessageForAnotherNetwork(t *testing.T) {
	hoodi := mustNetwork(t, "hoodi")
	stage := mustNetwork(t, "hoodi-stage")
	rng := rand.New(rand.NewSource(bindingSeed)) //nolint:gosec // fixed seed
	ids := seededIDs(rng, 4)
	owner := common.HexToAddress("0x9732188A963470668C5c2DA5F889F44394a2Ad95")

	cases := []struct {
		name     string
		instance crypto.Network
		message  crypto.Network
		mutate   func(*spec.Init)
	}{
		{"hoodi_instance_stage_message", hoodi, stage, nil},
		{"stage_instance_hoodi_message", stage, hoodi, nil},
		{"no_network_bound", crypto.Network{}, hoodi, nil},
		{"chain_differs", hoodi, hoodi, func(i *spec.Init) { i.ChainID = 1 }},
		{"fork_differs", hoodi, hoodi, func(i *spec.Init) { i.Fork = [4]byte{} }},
		{"contract_differs", hoodi, hoodi, func(i *spec.Init) { i.ContractAddress = [20]byte(stage.ContractAddress) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newInitCeremony(t, rng, ids, tc.instance)
			init := testInit(c.ops, tc.message, owner, 1)
			if tc.mutate != nil {
				tc.mutate(init)
			}
			o := c.owners[ids[0]]
			ts, err := o.Init(spec.NewID(), init)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrNetworkMismatch)
			require.Nil(t, ts)
			require.Nil(t, o.data, "no ceremony state may be created")

			// control: an instance bound to the message's own deployment accepts it
			ok := newInitCeremony(t, rng, ids, tc.message)
			ts, err = ok.owners[ids[0]].Init(spec.NewID(), testInit(ok.ops, tc.message, owner, 1))
			require.NoError(t, err)
			require.NotNil(t, ts)
		})
	}
}

// ---- resharing: PostReshare on the output of a real resharing ----

// reshareOutput is what kyber's resharing hands one new operator: its share of a polynomial and that
// polynomial's public commitments.
func reshareOutput(t *testing.T, poly *kyber_share.PriPoly, id uint64) *kyber_dkg.OptionResult {
	t.Helper()
	suite := kyber_bls.NewBLS12381Suite().G1().(kyber_dkg.Suite)
	_, commits := poly.Commit(suite.Point().Base()).Info()
	return &kyber_dkg.OptionResult{Result: &kyber_dkg.Result{Key: &kyber_dkg.DistKeyShare{
		Commits: commits,
		Share:   poly.Eval(int(id - 1)), //nolint:gosec // small test values
	}}}
}

func polyPublicKey(t *testing.T, poly *kyber_share.PriPoly) []byte {
	t.Helper()
	suite := kyber_bls.NewBLS12381Suite().G1().(kyber_dkg.Suite)
	b, err := poly.Commit(suite.Point().Base()).Commit().MarshalBinary()
	require.NoError(t, err)
	return b
}

type capturedOwner struct {
	owner *LocalOwner
	mu    sync.Mutex
	sent  []*wire.Transport
}

func (c *capturedOwner) outputs() []*spec.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*spec.Result
	for _, ts := range c.sent {
		if ts.Type != wire.OutputMessageType {
			continue
		}
		r := &spec.Result{}
		if err := r.UnmarshalSSZ(ts.Data); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func newCapturedOwner(t *testing.T, id uint64, key *rsa.PrivateKey, network crypto.Network) *capturedOwner {
	t.Helper()
	c := &capturedOwner{}
	c.owner = New(&OwnerOpts{
		Logger: zap.NewNop(),
		ID:     id,
		BroadcastF: func(b []byte) error {
			st := &wire.SignedTransport{}
			if err := st.UnmarshalSSZ(b); err != nil {
				return err
			}
			c.mu.Lock()
			c.sent = append(c.sent, st.Message)
			c.mu.Unlock()
			return nil
		},
		Suite:             kyber_bls.NewBLS12381Suite(),
		Signer:            crypto.RSASigner(key),
		EncryptFunc:       func(d []byte) ([]byte, error) { return spec_crypto.Encrypt(&key.PublicKey, d) },
		DecryptFunc:       func(d []byte) ([]byte, error) { return spec_crypto.Decrypt(key, d) },
		OperatorSecretKey: key,
		Version:           []byte("test.version"),
		Network:           network,
	})
	return c
}

// runPostReshare calls PostReshare and waits until it returns or sends its result.
func runPostReshare(t *testing.T, c *capturedOwner, res *kyber_dkg.OptionResult) (error, bool) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() { errCh <- c.owner.PostReshare(res) }()
	deadline := time.After(30 * time.Second)
	for {
		select {
		case err := <-errCh:
			return err, true
		case <-deadline:
			t.Fatal("PostReshare neither returned nor sent a result")
		case <-time.After(10 * time.Millisecond):
			if len(c.outputs()) > 0 {
				return nil, false
			}
		}
	}
}

type reshareCommittees struct {
	oldIDs, newIDs []uint64
	keys           map[uint64]*rsa.PrivateKey
	oldOps, newOps []*spec.Operator
}

// seededCommittees draws an old and a new committee that share some operators, with fresh RSA keys.
func seededCommittees(t *testing.T, rng *rand.Rand, oldN, newN int) reshareCommittees {
	t.Helper()
	pool := seededIDs(rng, oldN+newN)
	perm := rng.Perm(len(pool))
	retained := 1 + rng.Intn(minInt(oldN, newN)-1)
	var oldIDs, newIDs []uint64
	for i := 0; i < oldN; i++ {
		oldIDs = append(oldIDs, pool[perm[i]])
	}
	newIDs = append(newIDs, oldIDs[:retained]...)
	for i := oldN; len(newIDs) < newN; i++ {
		newIDs = append(newIDs, pool[perm[i]])
	}
	sortIDs(oldIDs)
	sortIDs(newIDs)
	c := reshareCommittees{oldIDs: oldIDs, newIDs: newIDs, keys: map[uint64]*rsa.PrivateKey{}}
	for _, id := range pool {
		if !containsID(oldIDs, id) && !containsID(newIDs, id) {
			continue
		}
		pv, pk, err := spec_crypto.GenerateRSAKeys()
		require.NoError(t, err)
		c.keys[id] = pv
		enc, err := spec_crypto.EncodeRSAPublicKey(pk)
		require.NoError(t, err)
		if containsID(oldIDs, id) {
			c.oldOps = append(c.oldOps, &spec.Operator{ID: id, PubKey: enc})
		}
		if containsID(newIDs, id) {
			c.newOps = append(c.newOps, &spec.Operator{ID: id, PubKey: enc})
		}
	}
	return c
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func sortIDs(ids []uint64) { sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] }) }

func containsID(ids []uint64, id uint64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func testReshare(c reshareCommittees, validatorPK []byte, network crypto.Network, owner common.Address, nonce uint64) *spec.Reshare {
	return &spec.Reshare{
		ValidatorPubKey:       validatorPK,
		OldOperators:          c.oldOps,
		NewOperators:          c.newOps,
		OldT:                  uint64(thresholdFor(len(c.oldOps))), //nolint:gosec // small test values
		NewT:                  uint64(thresholdFor(len(c.newOps))), //nolint:gosec // small test values
		Fork:                  network.ForkVersion(),
		WithdrawalCredentials: spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, owner),
		Owner:                 owner,
		Nonce:                 nonce,
		Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
		ChainID:               network.ChainID,
		ContractAddress:       [20]byte(network.ContractAddress),
	}
}

func (c *capturedOwner) startReshare(reqID [24]byte, reshare *spec.Reshare) {
	c.owner.data = &DKGdata{reqID: reqID, reshare: reshare}
}

// Every operator of the new committee signs for the validator key of its own resharing output, the
// full new committee's results verify for the request, and an operator that leaves the committee
// sends nothing. The old committee, which only needs a quorum to reshare, is not the committee the
// results verify against.
func TestPostReshareSignsDerivedValidatorKey(t *testing.T) {
	rng := rand.New(rand.NewSource(bindingSeed)) //nolint:gosec // fixed seed
	network := mustNetwork(t, "hoodi-stage")
	owner := common.HexToAddress("0x9732188A963470668C5c2DA5F889F44394a2Ad95")
	for _, oldN := range bindingSizes {
		for _, newN := range bindingSizes {
			c := seededCommittees(t, rng, oldN, newN)
			t.Run(fmt.Sprintf("%d_to_%d", oldN, newN), func(t *testing.T) {
				suite := kyber_bls.NewBLS12381Suite().G1().(kyber_dkg.Suite)
				poly := kyber_share.NewPriPoly(suite, thresholdFor(newN), nil, random.New())
				validatorPK := polyPublicKey(t, poly)
				reshare := testReshare(c, validatorPK, network, owner, 65536)
				reqID := spec.NewID()

				var results []*spec.Result
				for _, id := range c.newIDs {
					co := newCapturedOwner(t, id, c.keys[id], network)
					co.startReshare(reqID, reshare)
					err, returned := runPostReshare(t, co, reshareOutput(t, poly, id))
					if returned {
						require.NoError(t, err)
					}
					out := co.outputs()
					require.Len(t, out, 1, "new operator %d", id)
					require.Equal(t, id, out[0].OperatorID)
					require.Equal(t, validatorPK, out[0].SignedProof.Proof.ValidatorPubKey)
					results = append(results, out[0])
				}
				for _, id := range c.oldIDs {
					if containsID(c.newIDs, id) {
						continue
					}
					co := newCapturedOwner(t, id, c.keys[id], network)
					co.startReshare(reqID, reshare)
					// kyber gives a leaving operator no result
					err, returned := runPostReshare(t, co, &kyber_dkg.OptionResult{})
					require.True(t, returned)
					require.NoError(t, err)
					require.Empty(t, co.outputs(), "leaving operator %d", id)
					// and a leaving operator signs nothing even if handed a share
					err, returned = runPostReshare(t, co, reshareOutput(t, poly, id))
					require.True(t, returned)
					require.NoError(t, err)
					require.Empty(t, co.outputs(), "leaving operator %d", id)
				}

				require.Len(t, results, newN)
				_, _, _, sharesData, err := spec.ValidateResults(reshare.NewOperators, reshare.WithdrawalCredentials, validatorPK, reshare.Fork, owner, reshare.Nonce, phase0.Gwei(reshare.Amount), reqID, network.ChainID, [20]byte(network.ContractAddress), results)
				require.NoError(t, err)
				require.Len(t, sharesData, 96+400*newN)

				_, _, _, _, err = spec.ValidateResults(reshare.OldOperators, reshare.WithdrawalCredentials, validatorPK, reshare.Fork, owner, reshare.Nonce, phase0.Gwei(reshare.Amount), reqID, network.ChainID, [20]byte(network.ContractAddress), results)
				require.Error(t, err, "the new results must not verify against the old committee")
			})
		}
	}
}

// A new operator whose resharing output is not for the request's validator key, or whose share does
// not lie on the polynomial of its output, signs nothing.
func TestPostReshareRefusesForeignOutput(t *testing.T) {
	rng := rand.New(rand.NewSource(bindingSeed)) //nolint:gosec // fixed seed
	network := mustNetwork(t, "hoodi")
	owner := common.HexToAddress("0x9732188A963470668C5c2DA5F889F44394a2Ad95")
	suite := kyber_bls.NewBLS12381Suite().G1().(kyber_dkg.Suite)
	for _, newN := range bindingSizes {
		c := seededCommittees(t, rng, 4, newN)
		id := c.newIDs[rng.Intn(len(c.newIDs))]
		t.Run(fmt.Sprintf("%d", newN), func(t *testing.T) {
			poly := kyber_share.NewPriPoly(suite, thresholdFor(newN), nil, random.New())
			other := kyber_share.NewPriPoly(suite, thresholdFor(newN), nil, random.New())
			reshare := testReshare(c, polyPublicKey(t, poly), network, owner, 1)

			cases := []struct {
				name string
				res  func() *kyber_dkg.OptionResult
			}{
				{"output_for_another_validator_key", func() *kyber_dkg.OptionResult { return reshareOutput(t, other, id) }},
				{"share_of_another_polynomial", func() *kyber_dkg.OptionResult {
					r := reshareOutput(t, poly, id)
					r.Result.Key.Share = other.Eval(int(id - 1)) //nolint:gosec // small test values
					return r
				}},
				{"share_of_another_operator", func() *kyber_dkg.OptionResult {
					r := reshareOutput(t, poly, id)
					r.Result.Key.Share = &kyber_share.PriShare{I: int(id - 1), V: poly.Eval(int(id)).V} //nolint:gosec // small test values
					return r
				}},
				{"no_output", func() *kyber_dkg.OptionResult { return &kyber_dkg.OptionResult{} }},
				{"protocol_error", func() *kyber_dkg.OptionResult {
					return &kyber_dkg.OptionResult{Error: errors.New("resharing failed")}
				}},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					// control before
					ok := newCapturedOwner(t, id, c.keys[id], network)
					ok.startReshare(spec.NewID(), reshare)
					_, _ = runPostReshare(t, ok, reshareOutput(t, poly, id))
					require.Len(t, ok.outputs(), 1)

					co := newCapturedOwner(t, id, c.keys[id], network)
					co.startReshare(spec.NewID(), reshare)
					err, returned := runPostReshare(t, co, tc.res())
					require.True(t, returned, "PostReshare must return instead of signing")
					require.Error(t, err)
					require.Empty(t, co.outputs(), "nothing may be sent")
				})
			}
		})
	}
}

// ---- resign: the operator's own ceremony proof and the share it decrypts ----

var fixtureOperatorSKs = []string{
	fixtures.TestOperator1SK, fixtures.TestOperator2SK, fixtures.TestOperator3SK, fixtures.TestOperator4SK,
	fixtures.TestOperator5SK, fixtures.TestOperator6SK, fixtures.TestOperator7SK, fixtures.TestOperator8SK,
	fixtures.TestOperator9SK, fixtures.TestOperator10SK, fixtures.TestOperator11SK, fixtures.TestOperator12SK,
	fixtures.TestOperator13SK,
}

// fixtureShares are the fixture validators' key shares, by committee size and operator.
var fixtureShares = map[int][]string{
	4:  {fixtures.TestValidator4OperatorsShare1, fixtures.TestValidator4OperatorsShare2, fixtures.TestValidator4OperatorsShare3, fixtures.TestValidator4OperatorsShare4},
	7:  {fixtures.TestValidator7OperatorsShare1, fixtures.TestValidator7OperatorsShare2, fixtures.TestValidator7OperatorsShare3, fixtures.TestValidator7OperatorsShare4, fixtures.TestValidator7OperatorsShare5, fixtures.TestValidator7OperatorsShare6, fixtures.TestValidator7OperatorsShare7},
	10: {fixtures.TestValidator10OperatorsShare1, fixtures.TestValidator10OperatorsShare2, fixtures.TestValidator10OperatorsShare3, fixtures.TestValidator10OperatorsShare4, fixtures.TestValidator10OperatorsShare5, fixtures.TestValidator10OperatorsShare6, fixtures.TestValidator10OperatorsShare7, fixtures.TestValidator10OperatorsShare8, fixtures.TestValidator10OperatorsShare9, fixtures.TestValidator10OperatorsShare10},
	13: {fixtures.TestValidator13OperatorsShare1, fixtures.TestValidator13OperatorsShare2, fixtures.TestValidator13OperatorsShare3, fixtures.TestValidator13OperatorsShare4, fixtures.TestValidator13OperatorsShare5, fixtures.TestValidator13OperatorsShare6, fixtures.TestValidator13OperatorsShare7, fixtures.TestValidator13OperatorsShare8, fixtures.TestValidator13OperatorsShare9, fixtures.TestValidator13OperatorsShare10, fixtures.TestValidator13OperatorsShare11, fixtures.TestValidator13OperatorsShare12, fixtures.TestValidator13OperatorsShare13},
}

var fixtureValidators = map[int]string{
	4: fixtures.TestValidator4Operators, 7: fixtures.TestValidator7Operators,
	10: fixtures.TestValidator10Operators, 13: fixtures.TestValidator13Operators,
}

var (
	fixtureProofsMu    sync.Mutex
	fixtureProofsCache = map[int][]spec.SignedProof{}
)

// fixtureProofs returns the ceremony proofs a stored n-operator ceremony of a fixture validator
// holds: each fixture operator's share encrypted to that operator's key, in the encoding ceremonies
// write, and signed by that operator. Each call returns fresh copies of the signed proofs.
func fixtureProofs(n int) []*spec.SignedProof {
	fixtureProofsMu.Lock()
	defer fixtureProofsMu.Unlock()
	if _, ok := fixtureProofsCache[n]; !ok {
		validatorPK := fixtures.ShareSK(fixtureValidators[n]).GetPublicKey().Serialize()
		wc := spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, fixtures.TestOwnerAddress)
		var proofs []spec.SignedProof
		for i := 0; i < n; i++ {
			res, err := spec.BuildResult(uint64(i+1), [24]byte{}, fixtures.ShareSK(fixtureShares[n][i]), //nolint:gosec // small test values
				fixtures.OperatorSK(fixtureOperatorSKs[i]), validatorPK, fixtures.TestOwnerAddress, wc,
				[4]byte{0x10, 0x00, 0x09, 0x10}, 0, spec_crypto.MIN_ACTIVATION_BALANCE,
				560048, [20]byte(common.HexToAddress("0x80b1D93D1b27d0C2f6Bf11F8A29337537De575d2")))
			if err != nil {
				panic(err)
			}
			proofs = append(proofs, res.SignedProof)
		}
		fixtureProofsCache[n] = proofs
	}
	out := make([]*spec.SignedProof, n)
	for i := range fixtureProofsCache[n] {
		p := fixtureProofsCache[n][i]
		out[i] = &p
	}
	return out
}

// resignOwner is an operator instance with the fixture operator's RSA key that counts how often its
// share decryption runs.
func resignOwner(t *testing.T, id uint64, network crypto.Network) (*LocalOwner, *rsa.PrivateKey, *int) {
	t.Helper()
	key := fixtures.OperatorSK(fixtureOperatorSKs[id-1])
	decrypts := new(int)
	o := New(&OwnerOpts{
		Logger:            zap.NewNop(),
		ID:                id,
		BroadcastF:        func([]byte) error { return nil },
		Suite:             kyber_bls.NewBLS12381Suite(),
		Signer:            crypto.RSASigner(key),
		EncryptFunc:       func(d []byte) ([]byte, error) { return spec_crypto.Encrypt(&key.PublicKey, d) },
		DecryptFunc:       func(d []byte) ([]byte, error) { *decrypts++; return spec_crypto.Decrypt(key, d) },
		OperatorSecretKey: key,
		Version:           []byte("test.version"),
		Network:           network,
	})
	return o, key, decrypts
}

func fixtureResign(n int, network crypto.Network, nonce uint64) *wire.ResignMessage {
	proofs := fixtureProofs(n)
	return &wire.ResignMessage{
		Operators: fixtures.GenerateOperators(n),
		Resign: &spec.Resign{
			ValidatorPubKey:       proofs[0].Proof.ValidatorPubKey,
			Fork:                  network.ForkVersion(),
			WithdrawalCredentials: spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, fixtures.TestOwnerAddress),
			Owner:                 fixtures.TestOwnerAddress,
			Nonce:                 nonce,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               network.ChainID,
			ContractAddress:       [20]byte(network.ContractAddress),
		},
		Proofs: proofs,
	}
}

func resultOf(t *testing.T, ts *wire.Transport) *spec.Result {
	t.Helper()
	require.NotNil(t, ts)
	require.Equal(t, wire.OutputMessageType, ts.Type)
	r := &spec.Result{}
	require.NoError(t, r.UnmarshalSSZ(ts.Data))
	return r
}

// Every operator of a stored ceremony re-signs for the share in its own ceremony proof: the full
// committee's results verify for the request's deployment, each result carries the validator key
// and share key of that operator's proof, and each operator decrypted its share exactly once.
func TestResignSignsOwnProofShare(t *testing.T) {
	for _, n := range bindingSizes {
		for _, name := range []string{"hoodi", "hoodi-stage"} {
			t.Run(fmt.Sprintf("%d/%s", n, name), func(t *testing.T) {
				network := mustNetwork(t, name)
				msg := fixtureResign(n, network, 65535)
				reqID := spec.NewID()
				var results []*spec.Result
				for i := 1; i <= n; i++ {
					o, _, decrypts := resignOwner(t, uint64(i), network) //nolint:gosec // small test values
					ts, err := o.Resign(reqID, msg)
					require.NoError(t, err, "operator %d", i)
					r := resultOf(t, ts)
					require.Equal(t, 1, *decrypts)
					require.Equal(t, uint64(i), r.OperatorID) //nolint:gosec // small test values
					require.Equal(t, msg.Proofs[i-1].Proof.ValidatorPubKey, r.SignedProof.Proof.ValidatorPubKey)
					require.Equal(t, msg.Proofs[i-1].Proof.SharePubKey, r.SignedProof.Proof.SharePubKey)
					results = append(results, r)
				}
				_, _, _, sharesData, err := spec.ValidateResults(msg.Operators, msg.Resign.WithdrawalCredentials, msg.Resign.ValidatorPubKey, msg.Resign.Fork, msg.Resign.Owner, msg.Resign.Nonce, phase0.Gwei(msg.Resign.Amount), reqID, network.ChainID, [20]byte(network.ContractAddress), results)
				require.NoError(t, err)
				require.Len(t, sharesData, 96+400*n)
			})
		}
	}
}

// A ceremony proof signed by the operator's own key whose encrypted share does not decrypt to the
// share key the proof names is refused after the one decryption, and nothing is signed. Proofs that
// do not authenticate, and messages for another deployment, are refused before any decryption.
func TestResignRefusesUnauthenticatedOrMismatchedShare(t *testing.T) {
	rng := rand.New(rand.NewSource(bindingSeed)) //nolint:gosec // fixed seed
	hoodi := mustNetwork(t, "hoodi")
	stage := mustNetwork(t, "hoodi-stage")
	for _, n := range bindingSizes {
		id := uint64(rng.Intn(n) + 1) //nolint:gosec // small test values
		t.Run(fmt.Sprintf("%d", n), func(t *testing.T) {
			type tc struct {
				name     string
				instance crypto.Network
				build    func(t *testing.T, key *rsa.PrivateKey) *wire.ResignMessage
				decrypts int
			}
			resign := func(mutate func(m *wire.ResignMessage, key *rsa.PrivateKey)) func(t *testing.T, key *rsa.PrivateKey) *wire.ResignMessage {
				return func(t *testing.T, key *rsa.PrivateKey) *wire.ResignMessage {
					m := fixtureResign(n, hoodi, 7)
					mutate(m, key)
					return m
				}
			}
			resignProof := func(m *wire.ResignMessage, key *rsa.PrivateKey, p *spec.Proof) {
				root, err := p.HashTreeRoot()
				require.NoError(t, err)
				sig, err := spec_crypto.SignRSA(key, root[:])
				require.NoError(t, err)
				m.Proofs[id-1] = &spec.SignedProof{Proof: p, Signature: sig}
			}
			cases := []tc{
				{"share_of_another_key", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {
					other := &bls.SecretKey{}
					other.SetByCSPRNG()
					enc, err := spec_crypto.Encrypt(&key.PublicKey, []byte(other.SerializeToHexStr()))
					require.NoError(t, err)
					p := *m.Proofs[id-1].Proof
					p.EncryptedShare = enc
					resignProof(m, key, &p)
				}), 1},
				{"share_key_of_another_operator", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {
					p := *m.Proofs[id-1].Proof
					p.SharePubKey = m.Proofs[id%uint64(n)].Proof.SharePubKey //nolint:gosec // n is a small committee size
					resignProof(m, key, &p)
				}), 1},
				{"proof_not_signed_by_own_key", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {
					m.Proofs[id-1].Signature = bytes.Repeat([]byte{0x01}, 256)
				}), 0},
				{"proof_of_another_operator", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {
					m.Proofs[id-1] = m.Proofs[id%uint64(n)] //nolint:gosec // n is a small committee size
				}), 0},
				{"proof_for_another_validator", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {
					other := 4
					if n == 4 {
						other = 7
					}
					m.Resign.ValidatorPubKey = fixtureProofs(other)[0].Proof.ValidatorPubKey
				}), 0},
				{"message_for_another_network", stage, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {}), 0},
				{"message_chain_differs", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) { m.Resign.ChainID = 1 }), 0},
				{"message_contract_differs", hoodi, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {
					m.Resign.ContractAddress = [20]byte(stage.ContractAddress)
				}), 0},
				{"no_network_bound", crypto.Network{}, resign(func(m *wire.ResignMessage, key *rsa.PrivateKey) {}), 0},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					// control before
					ok, _, okDecrypts := resignOwner(t, id, hoodi)
					ts, err := ok.Resign(spec.NewID(), fixtureResign(n, hoodi, 7))
					require.NoError(t, err)
					resultOf(t, ts)
					require.Equal(t, 1, *okDecrypts)

					o, key, decrypts := resignOwner(t, id, c.instance)
					ts, err = o.Resign(spec.NewID(), c.build(t, key))
					require.Error(t, err)
					require.Nil(t, ts, "nothing may be signed")
					require.Equal(t, c.decrypts, *decrypts)
					require.NotContains(t, err.Error(), "SecretKey")
				})
			}
		})
	}
}
