package validator_test

// Real init ceremonies, run by in-process operators over TLS, and the public output they produce in
// the keyshares format with share proofs (v2.0.0).
//
// The operators run the real distributed key generation and return their real results. The shares
// data of each validator is the one that result validation returns for the full committee's
// results; only the JSON around it (the keyshares item, the deposit data and the proofs file) is
// put together here, the way the initiator writes it.

import (
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http/httptest"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/operator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

const (
	ceremonySeed    = int64(65537)
	ceremonyVersion = "test.version"
	ceremonyCerts   = "../../integration_test/certs/"
	sharePoPVersion = "v2.0.0"
)

// committee is a set of running operators, in ascending ID order.
type committee struct {
	ids     []uint64
	ops     wire.OperatorsCLI
	specOps []*spec.Operator
	keys    map[uint64]*rsa.PrivateKey
	servers []*httptest.Server
}

// validatorOutput is the public output of one validator of a ceremony.
type validatorOutput struct {
	Nonce       uint64
	ValidatorPK []byte
	SharesData  []byte
	Deposit     *wire.DepositDataCLI
	Keyshares   *wire.KeySharesCLI
	Proofs      []*wire.SignedProof
	Results     []*spec.Result
}

// ceremonyOutput is the output of count ceremonies of one committee for one owner, with the nonces
// nonce, nonce+1, ...
type ceremonyOutput struct {
	Network    crypto.Network
	Owner      common.Address
	Withdraw   common.Address
	Nonce      uint64
	Committee  *committee
	Validators []*validatorOutput
}

var (
	ceremonyMu         sync.Mutex
	ceremonyCommittees = map[int]*committee{}
	ceremonyOutputs    = map[string]*validatorOutput{}
	ceremonyRng        = rand.New(rand.NewSource(ceremonySeed)) //nolint:gosec // fixed seed
)

func mustResolve(t *testing.T, name string) crypto.Network {
	t.Helper()
	n, err := crypto.ResolveNetwork(name)
	require.NoError(t, err)
	return n
}

// testCommittee returns the running committee of n operators, started once per test binary. The IDs
// are distinct, ascending and drawn with the fixed seed.
func testCommittee(t *testing.T, n int) *committee {
	t.Helper()
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	if c, ok := ceremonyCommittees[n]; ok {
		return c
	}
	seen := map[uint64]bool{}
	var ids []uint64
	for len(ids) < n {
		id := uint64(ceremonyRng.Intn(300) + 1) //nolint:gosec // small test values
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	c := &committee{ids: ids, keys: map[uint64]*rsa.PrivateKey{}}
	for _, id := range ids {
		priv, pub, err := spec_crypto.GenerateRSAKeys()
		require.NoError(t, err)
		pkBytes, err := spec_crypto.EncodeRSAPublicKey(pub)
		require.NoError(t, err)
		sw := operator.NewSwitch(priv, zap.NewNop(), []byte(ceremonyVersion), pkBytes, id, &stubs.Client{ChainIDValue: 560048})
		// A legacy ceremony ends by sending the result files to every operator, which stores them here.
		outDir, err := os.MkdirTemp("", "dkg-operator")
		require.NoError(t, err)
		s := &operator.Server{Logger: zap.NewNop(), Router: chi.NewRouter(), State: sw, OutputPath: outDir}
		operator.RegisterRoutes(s)
		srv, err := test_utils.NewLocalHTTPSTestServer(s.Router, ceremonyCerts+"localhost.crt", ceremonyCerts+"localhost.key")
		require.NoError(t, err)
		c.keys[id] = priv
		c.servers = append(c.servers, srv)
		c.ops = append(c.ops, wire.OperatorCLI{Addr: srv.URL, ID: id, PubKey: pub})
		c.specOps = append(c.specOps, &spec.Operator{ID: id, PubKey: pkBytes})
	}
	ceremonyCommittees[n] = c
	return c
}

func testAddress(seed byte) common.Address {
	var a common.Address
	for i := range a {
		a[i] = seed + byte(i)*7
	}
	return a
}

// sharePoPCeremonies returns the output of count real init ceremonies of the n-operator committee on
// network, for owner and the nonces from nonce. Each ceremony is computed once per test binary and
// shared; callers must clone before changing its output.
func sharePoPCeremonies(t *testing.T, n int, networkName string, owner common.Address, nonce uint64, count int) *ceremonyOutput {
	t.Helper()
	c := testCommittee(t, n)
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	network := mustResolve(t, networkName)
	out := &ceremonyOutput{Network: network, Owner: owner, Withdraw: testAddress(0x51), Nonce: nonce, Committee: c}
	for i := 0; i < count; i++ {
		// Each ceremony is run once per test binary and shared by every caller that asks for it.
		key := fmt.Sprintf("%d/%s/%s/%d", n, networkName, owner.Hex(), nonce+uint64(i)) //nolint:gosec // small count
		v, ok := ceremonyOutputs[key]
		if !ok {
			var err error
			v, err = runCeremony(c, network, owner, out.Withdraw, nonce+uint64(i)) //nolint:gosec // small count
			require.NoError(t, err)
			ceremonyOutputs[key] = v
		}
		out.Validators = append(out.Validators, v)
	}
	return out
}

func runCeremony(c *committee, network crypto.Network, owner, withdraw common.Address, nonce uint64) (*validatorOutput, error) {
	clnt, err := initiator.New(c.ops, zap.NewNop(), ceremonyVersion, []string{ceremonyCerts + "rootCA.crt"}, false)
	if err != nil {
		return nil, err
	}
	init := &spec.Init{
		Operators:             c.specOps,
		T:                     uint64(utils.GetThreshold(c.ids)), //nolint:gosec // small values
		WithdrawalCredentials: spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, withdraw),
		Fork:                  network.ForkVersion(),
		Owner:                 owner,
		Nonce:                 nonce,
		Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
		ChainID:               network.ChainID,
		ContractAddress:       [20]byte(network.ContractAddress),
	}
	id := spec.NewID()
	pub, err := spec_crypto.EncodeRSAPublicKey(&clnt.PrivateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	instanceID, err := utils.GetInstanceIDfromMsg(init, id, pub)
	if err != nil {
		return nil, err
	}
	all := func(res map[uint64][]byte, errs map[uint64]error, err error) error {
		if err != nil {
			return err
		}
		if len(errs) != 0 || len(res) != len(c.ids) {
			return fmt.Errorf("%d responses, errors %v", len(res), errs)
		}
		return nil
	}
	exch, errs, err := clnt.SendInitMsg(id, init, c.specOps)
	if err := all(exch, errs, err); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	deals, errs, err := clnt.SendExchangeMsgs(instanceID, exch, c.specOps)
	if err := all(deals, errs, err); err != nil {
		return nil, fmt.Errorf("exchange: %w", err)
	}
	outputs, errs, err := clnt.SendKyberMsgs(instanceID, deals, c.specOps)
	if err := all(outputs, errs, err); err != nil {
		return nil, fmt.Errorf("deals: %w", err)
	}
	var results []*spec.Result
	for _, b := range outputs {
		st := &wire.SignedTransport{}
		if err := st.UnmarshalSSZ(b); err != nil {
			return nil, err
		}
		if st.Message.Type != wire.OutputMessageType {
			return nil, fmt.Errorf("unexpected message type %d", st.Message.Type)
		}
		r := &spec.Result{}
		if err := r.UnmarshalSSZ(st.Message.Data); err != nil {
			return nil, err
		}
		results = append(results, r)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].OperatorID < results[j].OperatorID })
	validatorPK, err := spec.RecoverValidatorPKFromResults(results)
	if err != nil {
		return nil, err
	}
	_, depositData, _, sharesData, err := spec.ValidateResults(c.specOps, init.WithdrawalCredentials, validatorPK, init.Fork, owner, nonce,
		phase0.Gwei(init.Amount), instanceID, network.ChainID, [20]byte(network.ContractAddress), results)
	if err != nil {
		return nil, err
	}
	deposit, err := crypto.BuildDepositDataCLI(network.Beacon, depositData, wire.DepositCliVersion)
	if err != nil {
		return nil, err
	}
	chainID := network.ChainID
	contract := network.ContractAddress
	pk := "0x" + hex.EncodeToString(validatorPK)
	ks := &wire.KeySharesCLI{
		Version:   sharePoPVersion,
		CreatedAt: time.Now().UTC(),
		Shares: []*wire.Data{{
			ShareData: wire.ShareData{
				OwnerNonce:      nonce,
				OwnerAddress:    owner.Hex(),
				PublicKey:       pk,
				Operators:       c.specOps,
				ChainID:         &chainID,
				ContractAddress: &contract,
			},
			Payload: wire.Payload{
				PublicKey:   pk,
				OperatorIDs: append([]uint64(nil), c.ids...),
				SharesData:  "0x" + hex.EncodeToString(sharesData),
			},
		}},
	}
	var proofs []*wire.SignedProof
	for _, r := range results {
		proofs = append(proofs, &wire.SignedProof{SignedProof: r.SignedProof})
	}
	return &validatorOutput{
		Nonce:       nonce,
		ValidatorPK: validatorPK,
		SharesData:  sharesData,
		Deposit:     deposit,
		Keyshares:   ks,
		Proofs:      proofs,
		Results:     results,
	}, nil
}

// legacyCeremony runs a real init ceremony through the initiator and returns its output as the
// legacy (v1.2.0) file of that ceremony: legacy shares data are the first 96+304n bytes of the
// shares data with share proofs (σ, the share keys and the encrypted shares, without the proofs),
// and a legacy item names no deployment.
func legacyCeremony(t *testing.T, n int, networkName string, owner common.Address, nonce uint64) (*wire.DepositDataCLI, *wire.KeySharesCLI, []*wire.SignedProof, error) {
	t.Helper()
	c := testCommittee(t, n)
	clnt, err := initiator.New(c.ops, zap.NewNop(), ceremonyVersion, []string{ceremonyCerts + "rootCA.crt"}, false)
	require.NoError(t, err)
	network := mustResolve(t, networkName)
	withdraw := testAddress(0x51)
	dd, ks, proofs, err := clnt.StartDKG(spec.NewID(), spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, withdraw), c.ids, network, owner,
		nonce, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
	if err != nil {
		return dd, ks, proofs, err
	}
	ks.Version = "v1.2.0"
	for _, item := range ks.Shares {
		item.ShareData.ChainID, item.ShareData.ContractAddress = nil, nil
		if legacy := 2 + 2*(96+304*n); len(item.Payload.SharesData) > legacy {
			item.Payload.SharesData = item.Payload.SharesData[:legacy]
		}
	}
	return dd, ks, proofs, nil
}

// cloneJSON returns a deep copy of v made through its JSON form.
func cloneJSON[T any](t *testing.T, v T) T {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	var out T
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}
