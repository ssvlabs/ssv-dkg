package integration_test

// Init, resign and reshare on real TLS operators produce v2.0.0 keyshares with share proofs, and
// every copy of that output carries exactly the bytes the initiator verified: the objects it
// returns, the /results messages it sends, the files each operator stores and the files and
// aggregate the result writer stores.
//
// Export of public ceremony artifacts (test-only). TestCeremonyOutputCopies writes the public
// artifacts of each ceremony it runs to <dir>/<operation>-n<operators>/ (operation init, resign or
// reshare; operators 4, 7, 10 or 13) when SSV_DKG_CEREMONY_EXPORT names an absolute directory:
//
//	SSV_DKG_CEREMONY_EXPORT=<dir> go test -count=1 -run '^TestCeremonyOutputCopies$' ./integration_test/
//
// Each directory holds registration-inputs.json (deployment, owner, nonce, operator IDs and RSA
// public keys, the input validator key and old committee for resign and reshare, as the test gave
// them), outputs.json (validator key, shares data, operator IDs), keyshares.json, proofs.json and
// deposit_data.json. Nothing else is written: no private key, share secret, RSA private key,
// keystore password, owner signature or log. Every export is scanned for those secrets before the
// test passes, and the scan is shown to find each of them when planted.

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/eip1271"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// ceremonyExportEnv names the directory the ceremony output tests export their public artifacts to.
// Without it the artifacts go to a temporary directory and are only checked.
const ceremonyExportEnv = "SSV_DKG_CEREMONY_EXPORT"

var outputAmount = uint64(spec_crypto.MIN_ACTIVATION_BALANCE)

// fixtureOwner returns the owner key of the released ceremonies under stubs/bulk.
func fixtureOwner(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	jsonBytes, err := os.ReadFile("./stubs/UTC--2024-06-14T14-05-12.366668334Z--dcc846fa10c7cfce9e6eb37e06ed93b666cfc5e9")
	require.NoError(t, err)
	password, err := os.ReadFile(filepath.Clean("./stubs/password"))
	require.NoError(t, err)
	k, err := keystore.DecryptKey(jsonBytes, string(password))
	require.NoError(t, err)
	return k.PrivateKey
}

func newOwnerKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	sk, err := eth_crypto.GenerateKey()
	require.NoError(t, err)
	return sk
}

// contractOwnerNode is a Hoodi node on which the owner is a contract that accepts every signature
// (EIP-1271).
func contractOwnerNode(owner common.Address) *stubs.Client {
	return &stubs.Client{
		ChainIDValue: testChainID,
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) {
			ret := make([]byte, 32)
			copy(ret[:4], eip1271.MAGIC_VALUE[:])
			return ret, nil
		},
		CodeAtMap: map[common.Address]bool{owner: true},
	}
}

func (e *outputEnv) runInit(t *testing.T, ids []uint64, network crypto.Network, nonce uint64) (*validatorOutput, error) {
	t.Helper()
	clnt := e.newInitiator(t)
	dd, ks, proofs, err := clnt.StartDKG(spec.NewID(), eth1Creds(e.withdraw), ids, network, e.owner, nonce, outputAmount)
	if err != nil {
		require.Nil(t, dd, "no output on failure")
		require.Nil(t, ks, "no output on failure")
		require.Nil(t, proofs, "no output on failure")
		return nil, err
	}
	return &validatorOutput{nonce: nonce, deposit: dd, keyshares: ks, proofs: proofs}, nil
}

func (e *outputEnv) resignMessages(t *testing.T, ids []uint64, network crypto.Network, proofs [][]*spec.SignedProof, nonces []uint64, amount uint64) []*wire.ResignMessage {
	t.Helper()
	clnt := e.newInitiator(t)
	var msgs []*wire.ResignMessage
	for i, p := range proofs {
		m, err := clnt.ConstructResignMessage(ids, p[0].Proof.ValidatorPubKey, network, eth1Creds(e.withdraw), e.owner, nonces[i], amount, p)
		require.NoError(t, err)
		msgs = append(msgs, m)
	}
	return msgs
}

func (e *outputEnv) runResign(t *testing.T, sk *ecdsa.PrivateKey, msgs []*wire.ResignMessage) ([]*validatorOutput, error) {
	t.Helper()
	clnt := e.newInitiator(t)
	dds, kss, proofs, err := executeResign(t, clnt, msgs, sk)
	if err != nil {
		require.Nil(t, dds, "no output on failure")
		require.Nil(t, kss, "no output on failure")
		require.Nil(t, proofs, "no output on failure")
		return nil, err
	}
	nonces := make([]uint64, len(msgs))
	for i, m := range msgs {
		nonces[i] = m.Resign.Nonce
	}
	return outputsOf(nonces, dds, kss, proofs), nil
}

func (e *outputEnv) reshareMessages(t *testing.T, oldIDs, newIDs []uint64, network crypto.Network, proofs [][]*spec.SignedProof, nonces []uint64, amount uint64) []*wire.ReshareMessage {
	t.Helper()
	clnt := e.newInitiator(t)
	var msgs []*wire.ReshareMessage
	for i, p := range proofs {
		m, err := clnt.ConstructReshareMessage(oldIDs, newIDs, p[0].Proof.ValidatorPubKey, network, eth1Creds(e.withdraw), e.owner, nonces[i], amount, p)
		require.NoError(t, err)
		msgs = append(msgs, m)
	}
	return msgs
}

func (e *outputEnv) runReshare(t *testing.T, sk *ecdsa.PrivateKey, msgs []*wire.ReshareMessage) ([]*validatorOutput, error) {
	t.Helper()
	clnt := e.newInitiator(t)
	dds, kss, proofs, err := executeReshare(t, clnt, msgs, sk)
	if err != nil {
		require.Nil(t, dds, "no output on failure")
		require.Nil(t, kss, "no output on failure")
		require.Nil(t, proofs, "no output on failure")
		return nil, err
	}
	nonces := make([]uint64, len(msgs))
	for i, m := range msgs {
		nonces[i] = m.Reshare.Nonce
	}
	return outputsOf(nonces, dds, kss, proofs), nil
}

func validatorKeys(proofs [][]*spec.SignedProof) [][]byte {
	out := make([][]byte, len(proofs))
	for i, p := range proofs {
		out[i] = p[0].Proof.ValidatorPubKey
	}
	return out
}

func specProofsOf(out []*validatorOutput) [][]*spec.SignedProof {
	res := make([][]*spec.SignedProof, len(out))
	for i, v := range out {
		res[i] = toSpecSignedProofs(v.proofs)
	}
	return res
}

// TestCeremonyOutputCopies runs init, then resign and reshare from the init's proofs, on each
// committee size, checks every copy of each output and exports the public artifacts.
func TestCeremonyOutputCopies(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	rng := rand.New(rand.NewSource(outputSeed)) //nolint:gosec // fixed seed
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		nonce := uint64(rng.Intn(1000)) //nolint:gosec // small test value
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			e := newOutputEnv(t, all[:n+1], hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			network := testNetwork
			ids := all[:n]
			var initOut *validatorOutput
			t.Run("init", func(t *testing.T) {
				sends, before := e.sendCounts(), e.snapshot(t)
				v, err := e.runInit(t, ids, network, nonce)
				require.NoError(t, err)
				want := &expectedOutput{network: network, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{nonce}}
				requireOutputCopies(t, e, want, []*validatorOutput{v}, sends, before)
				dir := exportCeremony(t, e, "init", want, nil, nil, []*validatorOutput{v}, sk, "")
				if n == 4 {
					requireScanFindsPlantedSecrets(t, e, dir, v, sk, "")
				}
				initOut = v
			})
			require.NotNil(t, initOut, "init produced the proofs that resign and reshare take")
			proofs := [][]*spec.SignedProof{toSpecSignedProofs(initOut.proofs)}
			t.Run("resign", func(t *testing.T) {
				msgs := e.resignMessages(t, ids, network, proofs, []uint64{nonce + 1}, outputAmount)
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runResign(t, sk, msgs)
				require.NoError(t, err)
				want := &expectedOutput{network: network, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{nonce + 1}, validator: validatorKeys(proofs)}
				requireOutputCopies(t, e, want, out, sends, before)
				dir := exportCeremony(t, e, "resign", want, nil, validatorKeys(proofs), out, sk, ownerSignature(t, msgs, sk))
				if n == 4 {
					requireScanFindsPlantedSecrets(t, e, dir, out[0], sk, ownerSignature(t, msgs, sk))
				}
			})
			t.Run("reshare", func(t *testing.T) {
				oldIDs, newIDs := reshareCommittees(all, n)
				old := proofs
				if len(oldIDs) != len(ids) {
					v, err := e.runInit(t, oldIDs, network, nonce+3)
					require.NoError(t, err)
					old = [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}
				}
				msgs := e.reshareMessages(t, oldIDs, newIDs, network, old, []uint64{nonce + 2}, outputAmount)
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runReshare(t, sk, msgs)
				require.NoError(t, err)
				want := &expectedOutput{network: network, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, newIDs), nonces: []uint64{nonce + 2}, validator: validatorKeys(old)}
				requireOutputCopies(t, e, want, out, sends, before)
				exportCeremony(t, e, "reshare", want, e.specOps(t, oldIDs), validatorKeys(old), out, sk, ownerSignature(t, msgs, sk))
			})
		})
	}
}

// releasedCommittees are the committees of the ceremonies under stubs/bulk, made by a v3 release.
var releasedCommittees = map[int][]uint64{
	4:  {11, 22, 33, 44},
	7:  {11, 22, 33, 44, 55, 66, 77},
	10: {11, 22, 33, 44, 55, 66, 77, 88, 99, 110},
	13: {11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 111, 112, 113},
}

// releasedProofs returns the proofs of the first count validators of a released ceremony with at
// least that many validators.
func releasedProofs(t *testing.T, n, validators int) [][]*spec.SignedProof {
	t.Helper()
	base := fmt.Sprintf("./stubs/bulk/%d", n)
	dirs, err := os.ReadDir(base)
	require.NoError(t, err)
	sizes := []int{1, 10, 100}
	require.Len(t, dirs, len(sizes))
	for i, d := range dirs {
		if sizes[i] >= validators {
			p := loadCeremonyProofs(t, base, d.Name(), sizes[i])
			require.GreaterOrEqual(t, len(p), validators)
			return p[:validators]
		}
	}
	t.Fatalf("no released ceremony of %d operators has %d validators", n, validators)
	return nil
}

func releasedAmount(n int) uint64 {
	if n == 13 {
		return 2048000000000
	}
	return outputAmount
}

// TestCeremonyOutputFromReleasedProofs resigns and reshares validators made by a v3 release, from
// the proofs.json files that release wrote.
func TestCeremonyOutputFromReleasedProofs(t *testing.T) {
	t.Parallel()
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := fixtureOwner(t)
			e := newFixtureOutputEnv(t, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			ids := releasedCommittees[n]
			proofs := releasedProofs(t, n, 1)
			require.Equal(t, e.owner, common.Address(proofs[0][0].Proof.Owner), "the released proofs belong to the fixture owner")
			t.Run("resign", func(t *testing.T) {
				msgs := e.resignMessages(t, ids, testNetwork, proofs, []uint64{10}, releasedAmount(n))
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runResign(t, sk, msgs)
				require.NoError(t, err)
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{10}, validator: validatorKeys(proofs)}, out, sends, before)
			})
			// The released validator of 4 operators moves to a committee of n.
			t.Run("reshare", func(t *testing.T) {
				old := releasedProofs(t, 4, 1)
				newIDs := exampleOperatorIDs[13-n:]
				msgs := e.reshareMessages(t, releasedCommittees[4], newIDs, testNetwork, old, []uint64{11}, outputAmount)
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runReshare(t, sk, msgs)
				require.NoError(t, err)
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, newIDs), nonces: []uint64{11}, validator: validatorKeys(old)}, out, sends, before)
			})
		})
	}
}

// TestCeremonyOutputOwnerMechanisms resigns and reshares for an externally owned account and for a
// contract owner that accepts the signature (EIP-1271).
func TestCeremonyOutputOwnerMechanisms(t *testing.T) {
	t.Parallel()
	for _, mech := range []string{"eoa", "eip1271"} {
		mech := mech
		t.Run(mech, func(t *testing.T) {
			t.Parallel()
			sk := fixtureOwner(t)
			owner := eth_crypto.PubkeyToAddress(sk.PublicKey)
			node := hoodiNode()
			if mech == "eip1271" {
				node = contractOwnerNode(owner)
			}
			e := newFixtureOutputEnv(t, node, owner)
			ids := releasedCommittees[4]
			proofs := releasedProofs(t, 4, 1)
			t.Run("resign", func(t *testing.T) {
				msgs := e.resignMessages(t, ids, testNetwork, proofs, []uint64{20}, outputAmount)
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runResign(t, sk, msgs)
				require.NoError(t, err)
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{20}, validator: validatorKeys(proofs)}, out, sends, before)
			})
			t.Run("reshare", func(t *testing.T) {
				newIDs := []uint64{55, 66, 77, 88}
				msgs := e.reshareMessages(t, ids, newIDs, testNetwork, proofs, []uint64{21}, outputAmount)
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runReshare(t, sk, msgs)
				require.NoError(t, err)
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: owner, withdraw: e.withdraw, committee: e.specOps(t, newIDs), nonces: []uint64{21}, validator: validatorKeys(proofs)}, out, sends, before)
			})
		})
	}
}

// TestBulkOutputAcrossNonce65535 produces validators whose owner nonces cross 65535: the files keep
// the full nonce, the signed nonce wraps.
func TestBulkOutputAcrossNonce65535(t *testing.T) {
	t.Parallel()
	nonces := consecutive(65534, 4)
	t.Run("init_resign_reshare", func(t *testing.T) {
		t.Parallel()
		sk := newOwnerKey(t)
		ids, newIDs := []uint64{11, 22, 33, 44}, []uint64{22, 33, 44, 55}
		e := newOutputEnv(t, []uint64{11, 22, 33, 44, 55}, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
		var inits []*validatorOutput
		t.Run("init", func(t *testing.T) {
			// The command line runs one ceremony per validator and writes them together.
			sends, before := e.sendCounts(), e.snapshot(t)
			for _, nonce := range nonces {
				v, err := e.runInit(t, ids, testNetwork, nonce)
				require.NoError(t, err)
				inits = append(inits, v)
			}
			requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: nonces}, inits, sends, before)
			requireWrappedNonces(t, e.owner, inits)
		})
		require.Len(t, inits, len(nonces))
		proofs := specProofsOf(inits)
		t.Run("resign", func(t *testing.T) {
			msgs := e.resignMessages(t, ids, testNetwork, proofs, nonces, outputAmount)
			sends, before := e.sendCounts(), e.snapshot(t)
			out, err := e.runResign(t, sk, msgs)
			require.NoError(t, err)
			requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: nonces, validator: validatorKeys(proofs)}, out, sends, before)
			requireWrappedNonces(t, e.owner, out)
		})
		t.Run("reshare", func(t *testing.T) {
			msgs := e.reshareMessages(t, ids, newIDs, testNetwork, proofs, nonces, outputAmount)
			sends, before := e.sendCounts(), e.snapshot(t)
			out, err := e.runReshare(t, sk, msgs)
			require.NoError(t, err)
			requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, newIDs), nonces: nonces, validator: validatorKeys(proofs)}, out, sends, before)
			requireWrappedNonces(t, e.owner, out)
		})
	})
	t.Run("released_resign", func(t *testing.T) {
		t.Parallel()
		sk := fixtureOwner(t)
		e := newFixtureOutputEnv(t, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
		ids := releasedCommittees[4]
		proofs := releasedProofs(t, 4, 3)
		wrap := consecutive(65535, 3)
		msgs := e.resignMessages(t, ids, testNetwork, proofs, wrap, outputAmount)
		sends, before := e.sendCounts(), e.snapshot(t)
		out, err := e.runResign(t, sk, msgs)
		require.NoError(t, err)
		requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: wrap, validator: validatorKeys(proofs)}, out, sends, before)
		requireWrappedNonces(t, e.owner, out)
	})
}

// requireWrappedNonces checks that σ signs the nonce modulo 2^16 while the file keeps the full
// nonce.
func requireWrappedNonces(t *testing.T, owner common.Address, out []*validatorOutput) {
	t.Helper()
	for _, v := range out {
		require.Equal(t, v.nonce, v.keyshares.Shares[0].ShareData.OwnerNonce, "the file keeps the full nonce")
		sigma := v.sharesData(t)[:96]
		require.NoError(t, crypto.VerifyOwnerNonceSignature(sigma, owner, v.validatorPK(t), v.nonce%65536))
		require.Contains(t, string(mustJSON(t, v.keyshares)), fmt.Sprintf(`"ownerNonce":%d`, v.nonce))
	}
}

// TestResultsSizeAtThirteenOperators measures the exact transmitted keyshares and proofs of a
// committee of 13 against the 32768-byte limit of each field.
func TestResultsSizeAtThirteenOperators(t *testing.T) {
	t.Parallel()
	sk := newOwnerKey(t)
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	e := newOutputEnv(t, all, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
	ids := all[:13]
	measure := func(t *testing.T, op string, sends map[uint64]int) {
		t.Helper()
		got := e.sendsSince(sends)
		require.NotEmpty(t, got)
		for id, bodies := range got {
			for _, body := range bodies {
				sr := decodeSentResult(t, id, body)
				t.Logf("%s n=13 operator %d: keyshares %d bytes, proofs %d bytes, deposit data %d bytes, transport %d bytes", op, id,
					len(sr.data.KeysharesData), len(sr.data.Proofs), len(sr.data.DepositData), len(body))
				require.LessOrEqual(t, len(sr.data.KeysharesData), 32768)
				require.LessOrEqual(t, len(sr.data.Proofs), 32768)
				var ks wire.KeySharesCLI
				require.NoError(t, json.Unmarshal(sr.data.KeysharesData, &ks))
				require.Len(t, ks.Shares[0].Payload.SharesData, 2+2*(96+400*13))
			}
		}
	}
	sends := e.sendCounts()
	v, err := e.runInit(t, ids, testNetwork, 1)
	require.NoError(t, err)
	measure(t, "init", sends)
	proofs := [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}
	sends = e.sendCounts()
	_, err = e.runResign(t, sk, e.resignMessages(t, ids, testNetwork, proofs, []uint64{2}, 2048000000000))
	require.NoError(t, err)
	measure(t, "resign", sends)
	oldIDs, newIDs := reshareCommittees(all, 13)
	v, err = e.runInit(t, oldIDs, testNetwork, 4)
	require.NoError(t, err)
	sends = e.sendCounts()
	_, err = e.runReshare(t, sk, e.reshareMessages(t, oldIDs, newIDs, testNetwork, [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}, []uint64{3}, 2048000000000))
	require.NoError(t, err)
	measure(t, "reshare", sends)
}

// ---- export of public ceremony artifacts ----

// exportedRegistration is what the test gave the ceremony, recorded from its own inputs.
type exportedRegistration struct {
	Operation             string   `json:"operation"`
	OperatorCount         int      `json:"operatorCount"`
	Network               string   `json:"network"`
	ChainID               uint64   `json:"chainId"`
	ContractAddress       string   `json:"contractAddress"`
	Owner                 string   `json:"owner"`
	Nonce                 uint64   `json:"nonce"`
	OperatorIDs           []uint64 `json:"operatorIds"`
	OperatorPublicKeys    []string `json:"operatorPublicKeys"`
	OldOperatorIDs        []uint64 `json:"oldOperatorIds,omitempty"`
	ValidatorPublicKey    string   `json:"validatorPublicKey,omitempty"`
	WithdrawalCredentials string   `json:"withdrawalCredentials"`
	Amount                uint64   `json:"amount"`
}

// exportedOutput is the registration the ceremony produced.
type exportedOutput struct {
	ValidatorPublicKey string   `json:"validatorPublicKey"`
	OperatorIDs        []uint64 `json:"operatorIds"`
	SharesData         string   `json:"sharesData"`
}

var exportedFiles = []string{"deposit_data.json", "keyshares.json", "outputs.json", "proofs.json", "registration-inputs.json"}

// exportCeremony writes the public artifacts of a one-validator ceremony to
// <export dir>/<operation>-n<operators>/, checks that they hold no secret and returns that
// directory. The export dir is $SSV_DKG_CEREMONY_EXPORT when it is set, else a temporary directory.
// Every file is written from the test's own records: registration-inputs.json from the inputs the
// test gave the ceremony; outputs.json, keyshares.json, proofs.json and deposit_data.json from the
// output the initiator returned, which the test has checked equals what was sent and stored.
func exportCeremony(t *testing.T, e *outputEnv, operation string, want *expectedOutput, oldCommittee []*spec.Operator, inputValidators [][]byte, out []*validatorOutput, ownerSK *ecdsa.PrivateKey, ownerSig string) string {
	t.Helper()
	require.Len(t, out, 1)
	v := out[0]
	root := os.Getenv(ceremonyExportEnv)
	if root == "" {
		root = t.TempDir()
	}
	dir := filepath.Join(root, fmt.Sprintf("%s-n%d", operation, len(want.committee)))
	require.NoError(t, os.MkdirAll(dir, 0o750))
	reg := exportedRegistration{
		Operation:             operation,
		OperatorCount:         len(want.committee),
		Network:               want.network.Name,
		ChainID:               want.network.ChainID,
		ContractAddress:       want.network.ContractAddress.Hex(),
		Owner:                 want.owner.Hex(),
		Nonce:                 want.nonces[0],
		WithdrawalCredentials: hex.EncodeToString(eth1Creds(want.withdraw)),
		Amount:                outputAmount,
	}
	for _, op := range want.committee {
		reg.OperatorIDs = append(reg.OperatorIDs, op.ID)
		reg.OperatorPublicKeys = append(reg.OperatorPublicKeys, string(op.PubKey))
	}
	for _, op := range oldCommittee {
		reg.OldOperatorIDs = append(reg.OldOperatorIDs, op.ID)
	}
	if inputValidators != nil {
		reg.ValidatorPublicKey = hex.EncodeToString(inputValidators[0])
	}
	outputs := exportedOutput{ValidatorPublicKey: v.deposit.PubKey, OperatorIDs: v.keyshares.Shares[0].Payload.OperatorIDs, SharesData: v.keyshares.Shares[0].Payload.SharesData}
	write := func(name string, b []byte) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	write("registration-inputs.json", mustJSON(t, reg))
	write("outputs.json", mustJSON(t, outputs))
	write("keyshares.json", mustJSON(t, v.keyshares))
	write("proofs.json", mustJSON(t, v.proofs))
	write("deposit_data.json", mustJSON(t, []*wire.DepositDataCLI{v.deposit}))
	requireNoSecrets(t, e, dir, v, ownerSK, ownerSig)
	return dir
}

// exportSecrets returns every secret an export of v must not hold, by label: the operators' and
// the initiator's RSA private keys in several encodings, the share secrets of v decrypted with each
// operator's own key, the owner's private key and the owner's signature.
func exportSecrets(t *testing.T, e *outputEnv, v *validatorOutput, ownerSK *ecdsa.PrivateKey, ownerSig string) map[string]string {
	t.Helper()
	secrets := map[string]string{}
	addKey := func(label string, k *rsa.PrivateKey) {
		secrets[label+" exponent hex"] = hex.EncodeToString(k.D.Bytes())
		secrets[label+" exponent decimal"] = k.D.String()
		for i, p := range k.Primes {
			secrets[fmt.Sprintf("%s prime %d", label, i)] = hex.EncodeToString(p.Bytes())
		}
		secrets[label+" PKCS1"] = base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(k))
		der, err := x509.MarshalPKCS8PrivateKey(k)
		require.NoError(t, err)
		secrets[label+" PKCS8"] = base64.StdEncoding.EncodeToString(der)
	}
	for id, s := range e.byID {
		addKey(fmt.Sprintf("operator %d RSA key", id), s.PrivKey)
	}
	addKey("initiator RSA key", e.clnt.PrivateKey)
	sd := v.sharesData(t)
	ids := v.keyshares.Shares[0].Payload.OperatorIDs
	parts, err := spec_crypto.ParseSharePoPSharesData(sd, len(ids))
	require.NoError(t, err)
	for i, id := range ids {
		plain, err := spec_crypto.Decrypt(e.byID[id].PrivKey, parts.EncryptedShares[i])
		require.NoError(t, err, "operator %d decrypts its share", id)
		secrets[fmt.Sprintf("share secret of operator %d", id)] = strings.TrimPrefix(string(plain), "0x")
	}
	if ownerSK != nil {
		secrets["owner private key"] = hex.EncodeToString(eth_crypto.FromECDSA(ownerSK))
	}
	if ownerSig != "" {
		secrets["owner signature"] = ownerSig
	}
	for label, s := range secrets {
		require.GreaterOrEqual(t, len(s), 32, "%s is long enough to search for", label)
	}
	return secrets
}

// exportMarkers are text that key files, password files and log lines carry.
var exportMarkers = []string{"PRIVATE KEY", "password", "\"level\"", "\"msg\""}

// exportFindings returns what is wrong with an export directory: a file other than the expected
// ones, or a file holding a secret or a marker.
func exportFindings(t *testing.T, dir string, secrets map[string]string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, en := range entries {
		names = append(names, en.Name())
	}
	sort.Strings(names)
	var findings []string
	if strings.Join(names, ",") != strings.Join(exportedFiles, ",") {
		findings = append(findings, fmt.Sprintf("files %v, want %v", names, exportedFiles))
	}
	for _, name := range names {
		b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // file listed from the test's own export directory
		require.NoError(t, err)
		low := strings.ToLower(string(b))
		for label, s := range secrets {
			if strings.Contains(low, strings.ToLower(s)) {
				findings = append(findings, fmt.Sprintf("%s holds the %s", name, label))
			}
		}
		for _, m := range exportMarkers {
			if strings.Contains(low, strings.ToLower(m)) {
				findings = append(findings, fmt.Sprintf("%s holds %q", name, m))
			}
		}
	}
	sort.Strings(findings)
	return findings
}

// requireNoSecrets checks an export directory: only the expected files, none holding a secret.
func requireNoSecrets(t *testing.T, e *outputEnv, dir string, v *validatorOutput, ownerSK *ecdsa.PrivateKey, ownerSig string) {
	t.Helper()
	require.Empty(t, exportFindings(t, dir, exportSecrets(t, e, v, ownerSK, ownerSig)))
}

// requireScanFindsPlantedSecrets copies an export directory, plants each kind of secret in turn and
// checks that the scan reports it: a scan that finds nothing proves nothing.
func requireScanFindsPlantedSecrets(t *testing.T, e *outputEnv, dir string, v *validatorOutput, ownerSK *ecdsa.PrivateKey, ownerSig string) {
	t.Helper()
	secrets := exportSecrets(t, e, v, ownerSK, ownerSig)
	labels := make([]string, 0, len(secrets))
	for l := range secrets {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	plant := func(name string, extra []byte) []string {
		work := t.TempDir()
		for _, f := range exportedFiles {
			b, err := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // fixed export file name in the test's own directory
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(work, f), b, 0o600))
		}
		path := filepath.Join(work, name)
		b, _ := os.ReadFile(path) //nolint:gosec // file in the test's own temporary directory
		require.NoError(t, os.WriteFile(path, append(b, extra...), 0o600))
		return exportFindings(t, work, secrets)
	}
	require.Empty(t, plant("keyshares.json", nil), "control: the copy is clean")
	for _, label := range labels {
		findings := plant("keyshares.json", []byte(secrets[label]))
		require.Contains(t, findings, "keyshares.json holds the "+label)
	}
	for _, m := range exportMarkers {
		findings := plant("proofs.json", []byte(strings.ToUpper(m)))
		require.Contains(t, findings, fmt.Sprintf("proofs.json holds %q", m))
	}
	require.NotEmpty(t, plant("operator.log", []byte("x")), "an extra file is reported")
}

// ownerSignature returns the owner's signature of a batch, as the initiator sends it.
func ownerSignature(t *testing.T, msgs any, sk *ecdsa.PrivateKey) string {
	t.Helper()
	return hex.EncodeToString(signMessages(t, msgs, sk))
}
