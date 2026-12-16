package crypto_test

// Tests of the keyshares checks.
//
// A v2.0.0 keyshares item carries shares data with share proofs: σ ‖ PK_1..PK_n ‖ Enc_1..Enc_n ‖
// π_1..π_n, 96 + 400n bytes, with fixed widths of 96, 48, 256 and 96 bytes. It is accepted only if
// its recorded chain ID and SSV contract are one enabled deployment, every value it records twice
// agrees as written, it matches the ceremony it must come from, and the shares data passes the five
// checks a node runs, in the node's order: length, encodings, σ, reconstruction, every proof. A
// failure names the step and, for one operator's key or proof, that operator.
//
// A v1.1.0 or v1.2.0 item carries shares data without share proofs, 96 + 304n bytes, and is checked
// as before, except that σ is checked over the owner nonce modulo 2^16.
//
// Valid inputs are real ceremony output (ceremony_output_test.go); every negative is a minimal change
// of one, checked against an unchanged copy before and after.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

var (
	g1Identity = append([]byte{0xc0}, make([]byte, 47)...)
	g2Identity = append([]byte{0xc0}, make([]byte, 95)...)
	ksOwner    = testAddress(0x11)
)

const ksNonce = uint64(7)

// Offsets of the parts of shares data for n operators, computed here from the layout.
func pkRange(n, i int) (int, int)        { return 96 + 48*i, 96 + 48*(i+1) }
func encRange(n, i int) (int, int)       { return 96 + 48*n + 256*i, 96 + 48*n + 256*(i+1) }
func proofRange(n, i int) (int, int)     { return 96 + 304*n + 96*i, 96 + 304*n + 96*(i+1) }
func part(b []byte, lo, hi int) []byte   { return append([]byte(nil), b[lo:hi]...) }
func put(b []byte, lo, hi int, v []byte) { copy(b[lo:hi], v) }

// expectation is what the checked item must match: the inputs of ValidateKeysharesCLI.
type expectation struct {
	ops    []*spec.Operator
	owner  [20]byte
	nonce  uint64
	valPub string
}

func expectationOf(out *ceremonyOutput, v *validatorOutput) expectation {
	ops := make([]*spec.Operator, len(out.Committee.specOps))
	for i, op := range out.Committee.specOps {
		ops[i] = &spec.Operator{ID: op.ID, PubKey: append([]byte(nil), op.PubKey...)}
	}
	return expectation{ops: ops, owner: out.Owner, nonce: v.Nonce, valPub: hex.EncodeToString(v.ValidatorPK)}
}

func sharesDataOf(t *testing.T, ks *wire.KeySharesCLI) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].Payload.SharesData, "0x"))
	require.NoError(t, err)
	return b
}

func setSharesData(ks *wire.KeySharesCLI, b []byte) {
	ks.Shares[0].Payload.SharesData = "0x" + hex.EncodeToString(b)
}

// requireStep asserts that err is a shares data verification failure at step, naming the operator
// when op is given and no operator otherwise, in its structured form and in its text.
func requireStep(t *testing.T, err error, step spec_crypto.SharePoPStep, op ...uint64) {
	t.Helper()
	require.Error(t, err)
	var spe *spec_crypto.SharePoPError
	require.True(t, errors.As(err, &spe), "not a shares data verification failure: %v", err)
	require.Equal(t, step, spe.Step, "step of: %v", err)
	require.Contains(t, err.Error(), step.String()+" step")
	if len(op) == 1 {
		require.True(t, spe.HasOperatorID, "no operator in: %v", err)
		require.Equal(t, op[0], spe.OperatorID, "operator of: %v", err)
		require.Contains(t, err.Error(), fmt.Sprintf("operator %d", op[0]))
	} else {
		require.False(t, spe.HasOperatorID, "unexpected operator in: %v", err)
	}
}

func requireIs(target error) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		require.True(t, errors.Is(err, target), "want %v, got %v", target, err)
	}
}

func stepIs(step spec_crypto.SharePoPStep, op ...uint64) func(*testing.T, error) {
	return func(t *testing.T, err error) { t.Helper(); requireStep(t, err, step, op...) }
}

// requireReconstruction requires the reconstruction step and no operator: from the share keys alone
// a reader cannot tell which of them is wrong.
func requireReconstruction(t *testing.T, err error) {
	t.Helper()
	requireStep(t, err, spec_crypto.SharePoPStepReconstruction)
	require.NotRegexp(t, `operator \d`, err.Error())
}

func atReconstruction() func(*testing.T, error) {
	return func(t *testing.T, err error) { t.Helper(); requireReconstruction(t, err) }
}

func both(a, b func(*testing.T, error)) func(*testing.T, error) {
	return func(t *testing.T, err error) { t.Helper(); a(t, err); b(t, err) }
}

func contains(s string) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		require.Contains(t, err.Error(), s)
	}
}

func TestSharesDataLayout(t *testing.T) {
	for n := 1; n <= 13; n++ {
		legacy, pop := 96+304*n, 96+400*n
		t.Run(fmt.Sprintf("%d", n), func(t *testing.T) {
			l, err := crypto.SharesDataLayout(make([]byte, legacy), n)
			require.NoError(t, err)
			require.Equal(t, wire.LegacyLayout, l)
			l, err = crypto.SharesDataLayout(make([]byte, pop), n)
			require.NoError(t, err)
			require.Equal(t, wire.SharePoPLayout, l)
			for _, size := range []int{0, 96, legacy - 1, legacy + 1, pop - 1, pop + 1, 96 + 352*n, pop + 96, legacy - 96} {
				_, err := crypto.SharesDataLayout(make([]byte, size), n)
				require.ErrorIs(t, err, crypto.ErrSharesDataLength, "length %d", size)
				require.Contains(t, err.Error(), fmt.Sprintf("%d", size))
			}
		})
	}
	t.Run("no_operators", func(t *testing.T) {
		for _, n := range []int{0, -1} {
			_, err := crypto.SharesDataLayout(make([]byte, 96), n)
			require.Error(t, err)
		}
	})
}

// σ is checked over the owner nonce modulo 2^16, for legacy files too; the full nonce stays in the
// file. Below 2^16 nothing changes.
func TestVerifyOwnerNonceSignatureNonceRule(t *testing.T) {
	sk := &bls.SecretKey{}
	sk.SetByCSPRNG()
	pk := sk.GetPublicKey().Serialize()
	owner := testAddress(0x23)
	sign := func(n uint64) []byte {
		h := eth_crypto.Keccak256([]byte(fmt.Sprintf("%s:%d", owner.Hex(), n)))
		return sk.SignByte(h).Serialize()
	}
	cases := map[string]uint64{
		"0": 0, "1": 1, "65535": 65535, "65536": 65536, "65537": 65537, "131071": 131071,
		"2^53+1": 1<<53 + 1, "max_uint64": math.MaxUint64,
	}
	for _, name := range []string{"0", "1", "65535", "65536", "65537", "131071", "2^53+1", "max_uint64"} {
		nonce := cases[name]
		t.Run(name, func(t *testing.T) {
			require.NoError(t, crypto.VerifyOwnerNonceSignature(sign(nonce%65536), owner, pk, nonce))
			full := crypto.VerifyOwnerNonceSignature(sign(nonce), owner, pk, nonce)
			if nonce < 65536 {
				require.NoError(t, full)
			} else {
				require.ErrorIs(t, full, crypto.ErrInvalidSignature)
			}
			require.ErrorIs(t, crypto.VerifyOwnerNonceSignature(sign((nonce+1)%65536), owner, pk, nonce), crypto.ErrInvalidSignature)
			require.ErrorIs(t, crypto.VerifyOwnerNonceSignature(sign(nonce%65536), testAddress(0x24), pk, nonce), crypto.ErrInvalidSignature)
		})
	}
}

// ---- the reference vectors, run under this module's dependency versions ----

type popVectors struct {
	Ciphersuite string `json:"ciphersuite"`
	Vectors     []struct {
		Name           string `json:"name"`
		ChainID        uint64 `json:"chain_id"`
		Contract       string `json:"contract"`
		Owner          string `json:"owner"`
		Nonce          uint64 `json:"nonce"`
		ValidatorPK    string `json:"validator_public_key"`
		SharePK        string `json:"share_public_key"`
		OperatorID     uint64 `json:"operator_id"`
		EncryptedShare string `json:"encrypted_key"`
		Preimage       string `json:"preimage"`
		Digest         string `json:"digest"`
		Signature      string `json:"signature"`
	} `json:"vectors"`
	WrongCiphersuite map[string]string `json:"wrong_ciphersuite"`
	Encodings        map[string]struct {
		Encoding  string `json:"encoding"`
		Canonical string `json:"canonical"`
	} `json:"encodings"`
}

// loadPoPVectors reads the reference vectors that the dkg-spec module this package is built with
// ships in its testing fixtures.
func loadPoPVectors(t *testing.T) *popVectors {
	t.Helper()
	pc := reflect.ValueOf(fixtures.GenerateOperators).Pointer()
	file, _ := runtime.FuncForPC(pc).FileLine(pc)
	require.NotEmpty(t, file)
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "vectors.json"))
	require.NoError(t, err)
	v := &popVectors{}
	require.NoError(t, json.Unmarshal(b, v))
	require.Equal(t, "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_", v.Ciphersuite)
	require.Len(t, v.Vectors, 6)
	require.Len(t, v.Encodings, 13)
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	require.NoError(t, err)
	return b
}

func TestSharePoPVectorsUnderThisModule(t *testing.T) {
	vs := loadPoPVectors(t)
	names := []string{"basic", "nonce_max", "nonce_wrapped", "mainnet", "hoodi", "large_operator_id"}
	byName := map[string]int{}
	for i, v := range vs.Vectors {
		byName[v.Name] = i
	}
	regOf := func(i int) spec_crypto.SharePoPRegistration {
		v := vs.Vectors[i]
		return spec_crypto.SharePoPRegistration{
			ChainID: v.ChainID, Contract: common.HexToAddress(v.Contract), Owner: common.HexToAddress(v.Owner),
			Nonce: v.Nonce, ValidatorPubKey: mustHex(t, v.ValidatorPK),
		}
	}
	for _, name := range names {
		t.Run("vectors/"+name, func(t *testing.T) {
			i, ok := byName[name]
			require.True(t, ok)
			v := vs.Vectors[i]
			pre, err := spec_crypto.SharePoPPreimage(regOf(i), mustHex(t, v.SharePK), v.OperatorID, mustHex(t, v.EncryptedShare))
			require.NoError(t, err)
			require.Equal(t, v.Preimage, hex.EncodeToString(pre))
			require.Len(t, pre, 202)
			require.Equal(t, v.Digest, hex.EncodeToString(eth_crypto.Keccak256(pre)))
			require.NoError(t, spec_crypto.VerifySharePoP(mustHex(t, v.SharePK), regOf(i), v.OperatorID, mustHex(t, v.EncryptedShare), mustHex(t, v.Signature)))
		})
	}
	basic := byName["basic"]
	for _, name := range []string{"basic_ciphersuite_signature", "sha3_digest_signature", "unhashed_preimage_signature"} {
		t.Run("wrong_ciphersuite/"+name, func(t *testing.T) {
			sig, ok := vs.WrongCiphersuite[name]
			require.True(t, ok)
			v := vs.Vectors[basic]
			require.Error(t, spec_crypto.VerifySharePoP(mustHex(t, v.SharePK), regOf(basic), v.OperatorID, mustHex(t, v.EncryptedShare), mustHex(t, sig)))
		})
	}
	for _, name := range encodingNames {
		t.Run("encodings/"+name, func(t *testing.T) {
			e, ok := vs.Encodings[name]
			require.True(t, ok)
			enc := mustHex(t, e.Encoding)
			check := spec_crypto.CheckBLSPublicKeyEncoding
			if len(enc) == 96 {
				check = spec_crypto.CheckBLSSignatureEncoding
			}
			if name == negatedG1Encoding {
				// The negated point is another valid key.
				require.NoError(t, check(enc))
				return
			}
			require.Error(t, check(enc))
		})
	}
}

var encodingNames = []string{
	"non_subgroup_g1", "non_subgroup_g2", "g1_x_plus_p", "g2_x_im_plus_p", "g2_x_re_plus_p", "g1_infinity_nonzero_x",
	"g2_infinity_nonzero_x", "g1_infinity_sign_bit", "g2_infinity_sign_bit", "g1_uncompressed_flag_cleared",
	"g1_sign_bit_flipped", "g1_last_bit_flip_off_curve", "g1_last_bit_flip_on_curve_non_subgroup",
}

const (
	// negatedG1Encoding is the one encoding in encodingNames that is a valid point: another key.
	negatedG1Encoding = "g1_sign_bit_flipped"
	// shareKeyPosition is the position of an operator's share key in the shares data.
	shareKeyPosition = "share_key"
)

// ---- v2.0.0 items: valid ceremony output ----

func TestValidateKeysharesCLISharePoP(t *testing.T) {
	for _, n := range []int{4, 7, 10, 13} {
		for _, name := range []string{"hoodi", "hoodi-stage"} {
			t.Run(fmt.Sprintf("%d/%s", n, name), func(t *testing.T) {
				out := sharePoPCeremonies(t, n, name, ksOwner, ksNonce, 1)
				v := out.Validators[0]
				require.Len(t, v.SharesData, 96+400*n)
				ks := cloneJSON(t, v.Keyshares)
				e := expectationOf(out, v)
				require.NoError(t, crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub))
				require.NoError(t, crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, out.Network))
				other := mustResolve(t, map[string]string{"hoodi": "hoodi-stage", "hoodi-stage": "hoodi"}[name])
				requireIs(crypto.ErrKeysharesNetwork)(t, crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, other))
				// The item records the deployment the ceremony ran on.
				net, err := crypto.SharePoPKeysharesNetwork(ks.Shares[0])
				require.NoError(t, err)
				require.Equal(t, out.Network.Name, net.Name)
				// Checking does not change the item.
				require.Equal(t, v.Keyshares.Shares[0].Payload.SharesData, ks.Shares[0].Payload.SharesData)
			})
		}
	}
	t.Run("nonce_65537", func(t *testing.T) {
		out := sharePoPCeremonies(t, 4, "hoodi", ksOwner, 65537, 1)
		v := out.Validators[0]
		ks := cloneJSON(t, v.Keyshares)
		e := expectationOf(out, v)
		require.Equal(t, uint64(65537), ks.Shares[0].ShareData.OwnerNonce, "the file keeps the full nonce")
		require.NoError(t, crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub))
		require.NoError(t, crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, out.Network))
		requireIs(crypto.ErrKeysharesMismatch)(t, crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, 1, e.valPub))
	})
}

// ---- v2.0.0 items: every negative, through both entry points ----

type itemCase struct {
	name string
	// mutate changes the item and the expectation; other is a second real ceremony of the same
	// committee and owner (another validator key, the next nonce).
	mutate func(t *testing.T, ks *wire.KeySharesCLI, e *expectation, other *validatorOutput)
	// check judges the error of ValidateKeysharesCLI, which takes the deployment from the item.
	check func(*testing.T, error)
	// checkExpected judges ValidateSharePoPKeysharesCLI with the ceremony's deployment; nil means
	// the same as check.
	checkExpected func(*testing.T, error)
}

func sharePoPItemCases(n int, out *ceremonyOutput, rng *rand.Rand) []itemCase {
	ids := out.Committee.ids
	j := rng.Intn(n)
	otherNet := map[string]string{"hoodi": "hoodi-stage", "hoodi-stage": "hoodi"}[out.Network.Name]
	sd := func(f func(b []byte, other []byte) []byte) func(*testing.T, *wire.KeySharesCLI, *expectation, *validatorOutput) {
		return func(tt *testing.T, ks *wire.KeySharesCLI, _ *expectation, o *validatorOutput) {
			setSharesData(ks, f(sharesDataOf(tt, ks), o.SharesData))
		}
	}
	data := func(f func(d *wire.ShareData, p *wire.Payload, e *expectation, o *validatorOutput)) func(*testing.T, *wire.KeySharesCLI, *expectation, *validatorOutput) {
		return func(_ *testing.T, ks *wire.KeySharesCLI, e *expectation, o *validatorOutput) {
			f(&ks.Shares[0].ShareData, &ks.Shares[0].Payload, e, o)
		}
	}
	u64 := func(v uint64) *uint64 { return &v }
	addr := func(s string) *common.Address { a := common.HexToAddress(s); return &a }
	otherOwner := testAddress(0x99)
	shiftIDs := func(d *wire.ShareData, p *wire.Payload, e *expectation, _ *validatorOutput) {
		for i := range p.OperatorIDs {
			p.OperatorIDs[i] += 1000
			d.Operators[i].ID += 1000
			e.ops[i].ID += 1000
		}
	}
	swap := func(b []byte, r func(int) (int, int), a, c int) []byte {
		alo, ahi := r(a)
		clo, chi := r(c)
		x, y := part(b, alo, ahi), part(b, clo, chi)
		put(b, alo, ahi, y)
		put(b, clo, chi, x)
		return b
	}
	pkR := func(i int) (int, int) { return pkRange(n, i) }
	encR := func(i int) (int, int) { return encRange(n, i) }
	proofR := func(i int) (int, int) { return proofRange(n, i) }

	return []itemCase{
		// The file version.
		{name: "version_v1.2.0", mutate: func(_ *testing.T, ks *wire.KeySharesCLI, _ *expectation, _ *validatorOutput) {
			ks.Version = wire.KeysharesVersionV120
		},
			check: requireIs(crypto.ErrKeysharesDomainInLegacyItem), checkExpected: contains("v1.2.0")},
		{name: "version_v1.2.0_without_domain", mutate: func(_ *testing.T, ks *wire.KeySharesCLI, _ *expectation, _ *validatorOutput) {
			ks.Version = wire.KeysharesVersionV120
			ks.Shares[0].ShareData.ChainID, ks.Shares[0].ShareData.ContractAddress = nil, nil
		}, check: requireIs(crypto.ErrSharesDataLayout), checkExpected: contains("v1.2.0")},
		{name: "version_v1.1.0_without_domain", mutate: func(_ *testing.T, ks *wire.KeySharesCLI, _ *expectation, _ *validatorOutput) {
			ks.Version = "v1.1.0"
			ks.Shares[0].ShareData.ChainID, ks.Shares[0].ShareData.ContractAddress = nil, nil
		}, check: requireIs(crypto.ErrSharesDataLayout), checkExpected: contains("v1.1.0")},
		{name: "version_v2.0.1", mutate: func(_ *testing.T, ks *wire.KeySharesCLI, _ *expectation, _ *validatorOutput) { ks.Version = "v2.0.1" },
			check: requireIs(wire.ErrUnknownKeysharesVersion)},
		{name: "version_empty", mutate: func(_ *testing.T, ks *wire.KeySharesCLI, _ *expectation, _ *validatorOutput) { ks.Version = "" },
			check: requireIs(wire.ErrUnknownKeysharesVersion)},

		// The recorded deployment.
		{name: "chainId_absent", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.ChainID = nil }),
			check: requireIs(crypto.ErrKeysharesDomainMissing)},
		{name: "contractAddress_absent", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.ContractAddress = nil }),
			check: requireIs(crypto.ErrKeysharesDomainMissing)},
		{name: "domain_absent", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.ChainID, d.ContractAddress = nil, nil
		}), check: requireIs(crypto.ErrKeysharesDomainMissing)},
		{name: "chain_mainnet", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.ChainID = u64(1) }),
			check: requireIs(crypto.ErrKeysharesNetwork)},
		{name: "contract_mainnet", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.ContractAddress = addr("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1")
		}), check: requireIs(crypto.ErrKeysharesNetwork)},
		{name: "mainnet_pair", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.ChainID, d.ContractAddress = u64(1), addr("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1")
		}), check: requireIs(crypto.ErrKeysharesNetwork)},
		{name: "chain_plus_one", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.ChainID = u64(560049) }),
			check: requireIs(crypto.ErrKeysharesNetwork)},
		{name: "chain_zero", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.ChainID = u64(0) }),
			check: requireIs(crypto.ErrKeysharesNetwork)},
		{name: "contract_zero", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.ContractAddress = &common.Address{}
		}),
			check: requireIs(crypto.ErrKeysharesNetwork)},
		{name: "chain_max", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.ChainID = u64(math.MaxUint64)
		}),
			check: requireIs(crypto.ErrKeysharesNetwork)},
		// The other enabled deployment on the same chain: σ does not cover the contract, every share
		// proof does, so the first proof fails; a caller that knows the deployment refuses it first.
		{name: "other_deployment", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			n, _ := crypto.ResolveNetwork(otherNet)
			a := n.ContractAddress
			d.ContractAddress = &a
		}), check: stepIs(spec_crypto.SharePoPStepProof, ids[0]), checkExpected: requireIs(crypto.ErrKeysharesNetwork)},

		// The owner, nonce and validator key, and every value the item records twice.
		{name: "owner_other", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.OwnerAddress = otherOwner.Hex()
		}),
			check: both(requireIs(crypto.ErrKeysharesMismatch), contains("owner"))},
		{name: "owner_lowercase", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.OwnerAddress = strings.ToLower(d.OwnerAddress)
		}), check: both(requireIs(crypto.ErrKeysharesMismatch), contains("owner"))},
		{name: "owner_both_other", mutate: data(func(d *wire.ShareData, _ *wire.Payload, e *expectation, _ *validatorOutput) {
			d.OwnerAddress = otherOwner.Hex()
			e.owner = otherOwner
		}), check: stepIs(spec_crypto.SharePoPStepRegistrationSignature)},
		{name: "nonce_plus_one", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.OwnerNonce++ }),
			check: both(requireIs(crypto.ErrKeysharesMismatch), contains("nonce"))},
		{name: "nonce_both_plus_one", mutate: data(func(d *wire.ShareData, _ *wire.Payload, e *expectation, _ *validatorOutput) {
			d.OwnerNonce++
			e.nonce++
		}), check: stepIs(spec_crypto.SharePoPStepRegistrationSignature)},
		{name: "data_key_differs_from_payload", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, o *validatorOutput) {
			d.PublicKey = "0x" + hex.EncodeToString(o.ValidatorPK)
		}), check: both(requireIs(crypto.ErrKeysharesMismatch), contains("public key"))},
		{name: "payload_key_differs_from_data", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, o *validatorOutput) {
			p.PublicKey = "0x" + hex.EncodeToString(o.ValidatorPK)
		}), check: both(requireIs(crypto.ErrKeysharesMismatch), contains("public key"))},
		{name: "payload_key_uppercase", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, _ *validatorOutput) {
			p.PublicKey = "0x" + strings.ToUpper(strings.TrimPrefix(p.PublicKey, "0x"))
		}), check: both(requireIs(crypto.ErrKeysharesMismatch), contains("public key"))},
		{name: "expected_key_other", mutate: data(func(_ *wire.ShareData, _ *wire.Payload, e *expectation, o *validatorOutput) {
			e.valPub = hex.EncodeToString(o.ValidatorPK)
		}), check: both(requireIs(crypto.ErrKeysharesMismatch), contains("public key"))},
		{name: "key_everywhere_other", mutate: data(func(d *wire.ShareData, p *wire.Payload, e *expectation, o *validatorOutput) {
			e.valPub = hex.EncodeToString(o.ValidatorPK)
			d.PublicKey, p.PublicKey = "0x"+e.valPub, "0x"+e.valPub
		}), check: stepIs(spec_crypto.SharePoPStepRegistrationSignature)},
		{name: "payload_ids_swapped", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, _ *validatorOutput) {
			p.OperatorIDs[0], p.OperatorIDs[1] = p.OperatorIDs[1], p.OperatorIDs[0]
		}), check: requireIs(crypto.ErrKeysharesMismatch)},
		{name: "data_operators_swapped", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.Operators[0], d.Operators[1] = d.Operators[1], d.Operators[0]
		}), check: requireIs(crypto.ErrKeysharesMismatch)},
		{name: "ids_swapped_everywhere", mutate: data(func(d *wire.ShareData, p *wire.Payload, e *expectation, _ *validatorOutput) {
			p.OperatorIDs[0], p.OperatorIDs[1] = p.OperatorIDs[1], p.OperatorIDs[0]
			d.Operators[0], d.Operators[1] = d.Operators[1], d.Operators[0]
			e.ops[0], e.ops[1] = e.ops[1], e.ops[0]
		}), check: contains("ascending")},
		{name: "duplicate_id_everywhere", mutate: data(func(d *wire.ShareData, p *wire.Payload, e *expectation, _ *validatorOutput) {
			p.OperatorIDs[1] = p.OperatorIDs[0]
			d.Operators[1].ID = d.Operators[0].ID
			e.ops[1].ID = e.ops[0].ID
		}), check: contains("ascending")},
		{name: "ids_shifted_everywhere", mutate: data(shiftIDs), check: atReconstruction()},
		{name: "operator_key_other", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) {
			d.Operators[j].PubKey = d.Operators[(j+1)%n].PubKey
		}), check: requireIs(crypto.ErrKeysharesMismatch)},
		{name: "operators_null", mutate: data(func(d *wire.ShareData, _ *wire.Payload, _ *expectation, _ *validatorOutput) { d.Operators = nil }),
			check: requireIs(crypto.ErrKeysharesMismatch)},
		{name: "operator_dropped_everywhere", mutate: data(func(d *wire.ShareData, p *wire.Payload, e *expectation, _ *validatorOutput) {
			d.Operators = d.Operators[:n-1]
			p.OperatorIDs = p.OperatorIDs[:n-1]
			e.ops = e.ops[:n-1]
		}), check: stepIs(spec_crypto.SharePoPStepOperators)},

		// Malformed text.
		{name: "sharesData_not_hex", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, _ *validatorOutput) {
			b := []byte(p.SharesData)
			b[2+2*(96+48*j)] = 'z'
			p.SharesData = string(b)
		}), check: requireIs(crypto.ErrKeysharesFormat)},
		{name: "sharesData_odd_length", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, _ *validatorOutput) {
			p.SharesData = p.SharesData[:len(p.SharesData)-1]
		}), check: requireIs(crypto.ErrKeysharesFormat)},
		{name: "sharesData_no_prefix", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, _ *validatorOutput) {
			p.SharesData = strings.TrimPrefix(p.SharesData, "0x")
		}), check: requireIs(crypto.ErrKeysharesFormat)},
		{name: "sharesData_upper_prefix", mutate: data(func(_ *wire.ShareData, p *wire.Payload, _ *expectation, _ *validatorOutput) {
			p.SharesData = "0X" + strings.TrimPrefix(p.SharesData, "0x")
		}), check: requireIs(crypto.ErrKeysharesFormat)},
		{name: "publicKey_not_hex_everywhere", mutate: data(func(d *wire.ShareData, p *wire.Payload, e *expectation, _ *validatorOutput) {
			e.valPub = "zz" + e.valPub[2:]
			d.PublicKey, p.PublicKey = "0x"+e.valPub, "0x"+e.valPub
		}), check: requireIs(crypto.ErrKeysharesFormat)},

		// Length: the layout follows from the length alone.
		{name: "legacy_bytes", mutate: sd(func(b, _ []byte) []byte { return b[:96+304*n] }),
			check: both(stepIs(spec_crypto.SharePoPStepLength), requireIs(crypto.ErrSharesDataLayout))},
		{name: "truncated_one_byte", mutate: sd(func(b, _ []byte) []byte { return b[:len(b)-1] }), check: stepIs(spec_crypto.SharePoPStepLength)},
		{name: "appended_one_byte", mutate: sd(func(b, _ []byte) []byte { return append(b, 0) }), check: stepIs(spec_crypto.SharePoPStepLength)},
		{name: "appended_signature", mutate: sd(func(b, _ []byte) []byte { return append(b, part(b, 0, 96)...) }), check: stepIs(spec_crypto.SharePoPStepLength)},
		{name: "empty", mutate: sd(func(_, _ []byte) []byte { return nil }), check: stepIs(spec_crypto.SharePoPStepLength)},

		// Encodings.
		{name: "signature_identity", mutate: sd(func(b, _ []byte) []byte { put(b, 0, 96, g2Identity); return b }),
			check: stepIs(spec_crypto.SharePoPStepEncoding)},
		{name: "signature_compression_flag_cleared", mutate: sd(func(b, _ []byte) []byte { b[0] &^= 0x80; return b }),
			check: stepIs(spec_crypto.SharePoPStepEncoding)},
		{name: "share_key_identity", mutate: sd(func(b, _ []byte) []byte { lo, hi := pkRange(n, j); put(b, lo, hi, g1Identity); return b }),
			check: stepIs(spec_crypto.SharePoPStepEncoding, ids[j])},
		{name: "share_key_compression_flag_cleared", mutate: sd(func(b, _ []byte) []byte { lo, _ := pkRange(n, j); b[lo] &^= 0x80; return b }),
			check: stepIs(spec_crypto.SharePoPStepEncoding, ids[j])},
		{name: "proof_identity", mutate: sd(func(b, _ []byte) []byte { lo, hi := proofRange(n, j); put(b, lo, hi, g2Identity); return b }),
			check: stepIs(spec_crypto.SharePoPStepEncoding, ids[j])},

		// σ.
		{name: "signature_is_a_proof", mutate: sd(func(b, _ []byte) []byte { lo, hi := proofRange(n, 0); put(b, 0, 96, part(b, lo, hi)); return b }),
			check: stepIs(spec_crypto.SharePoPStepRegistrationSignature)},
		{name: "signature_of_other_ceremony", mutate: sd(func(b, o []byte) []byte { put(b, 0, 96, part(o, 0, 96)); return b }),
			check: stepIs(spec_crypto.SharePoPStepRegistrationSignature)},

		// Reconstruction, with valid group points that are not on the polynomial.
		{name: "share_key_unused_point_last", mutate: sd(func(b, o []byte) []byte { lo, hi := pkRange(n, n-1); put(b, lo, hi, part(o, lo, hi)); return b }),
			check: atReconstruction()},
		{name: "share_key_unused_point_first", mutate: sd(func(b, o []byte) []byte { lo, hi := pkRange(n, 0); put(b, lo, hi, part(o, lo, hi)); return b }),
			check: atReconstruction()},
		{name: "share_keys_swapped", mutate: sd(func(b, _ []byte) []byte { return swap(b, pkR, n-2, n-1) }),
			check: atReconstruction()},

		// Proofs.
		{name: "proof_of_other_ceremony", mutate: sd(func(b, o []byte) []byte { lo, hi := proofRange(n, j); put(b, lo, hi, part(o, lo, hi)); return b }),
			check: stepIs(spec_crypto.SharePoPStepProof, ids[j])},
		{name: "proofs_swapped", mutate: sd(func(b, _ []byte) []byte { return swap(b, proofR, 0, 1) }),
			check: stepIs(spec_crypto.SharePoPStepProof, ids[0])},
		{name: "ciphertext_changed", mutate: sd(func(b, _ []byte) []byte { lo, _ := encRange(n, j); b[lo+rng.Intn(256)] ^= 0x01; return b }),
			check: stepIs(spec_crypto.SharePoPStepProof, ids[j])},
		{name: "ciphertexts_swapped", mutate: sd(func(b, _ []byte) []byte { return swap(b, encR, 0, 1) }),
			check: stepIs(spec_crypto.SharePoPStepProof, ids[0])},
	}
}

func TestValidateKeysharesCLISharePoPRejects(t *testing.T) {
	rng := rand.New(rand.NewSource(ceremonySeed)) //nolint:gosec // fixed seed
	for _, size := range []struct {
		n   int
		net string
	}{{4, "hoodi"}, {7, "hoodi-stage"}} {
		out := sharePoPCeremonies(t, size.n, size.net, ksOwner, ksNonce, 2)
		v, other := out.Validators[0], out.Validators[1]
		for _, c := range sharePoPItemCases(size.n, out, rng) {
			t.Run(fmt.Sprintf("%d/%s", size.n, c.name), func(t *testing.T) {
				control := func() {
					ks := cloneJSON(t, v.Keyshares)
					e := expectationOf(out, v)
					require.NoError(t, crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub), "control")
				}
				control()
				ks := cloneJSON(t, v.Keyshares)
				e := expectationOf(out, v)
				c.mutate(t, ks, &e, other)
				c.check(t, crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub))
				checkExpected := c.checkExpected
				if checkExpected == nil {
					checkExpected = c.check
				}
				checkExpected(t, crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, out.Network))
				control()
			})
		}
	}
}

// With several defects, the first failing step in the node's order is reported.
func TestValidateKeysharesCLIStepOrder(t *testing.T) {
	for _, size := range []struct {
		n   int
		net string
	}{{4, "hoodi"}, {7, "hoodi-stage"}} {
		n := size.n
		out := sharePoPCeremonies(t, n, size.net, ksOwner, ksNonce, 2)
		v, o := out.Validators[0], out.Validators[1]
		ids := out.Committee.ids
		replace := func(b []byte, lo, hi int, with []byte) { put(b, lo, hi, with) }
		cases := []struct {
			name   string
			mutate func(b []byte, ks *wire.KeySharesCLI, e *expectation) []byte
			check  func(*testing.T, error)
		}{
			{"operators_before_length", func(b []byte, ks *wire.KeySharesCLI, e *expectation) []byte {
				ks.Shares[0].ShareData.Operators = ks.Shares[0].ShareData.Operators[:n-1]
				ks.Shares[0].Payload.OperatorIDs = ks.Shares[0].Payload.OperatorIDs[:n-1]
				e.ops = e.ops[:n-1]
				return b[:len(b)-1]
			}, stepIs(spec_crypto.SharePoPStepOperators)},
			{"length_before_encoding", func(b []byte, _ *wire.KeySharesCLI, _ *expectation) []byte {
				replace(b, 0, 96, g2Identity)
				return append(b, part(b, 0, 96)...)
			}, stepIs(spec_crypto.SharePoPStepLength)},
			{"encoding_before_signature", func(b []byte, _ *wire.KeySharesCLI, _ *expectation) []byte {
				lo, hi := proofRange(n, 0)
				replace(b, 0, 96, part(b, lo, hi))
				lo, hi = pkRange(n, n-1)
				replace(b, lo, hi, g1Identity)
				return b
			}, stepIs(spec_crypto.SharePoPStepEncoding, ids[n-1])},
			{"proof_encoding_before_signature", func(b []byte, _ *wire.KeySharesCLI, _ *expectation) []byte {
				replace(b, 0, 96, part(o.SharesData, 0, 96))
				lo, hi := proofRange(n, n-1)
				replace(b, lo, hi, g2Identity)
				return b
			}, stepIs(spec_crypto.SharePoPStepEncoding, ids[n-1])},
			{"signature_before_reconstruction", func(b []byte, _ *wire.KeySharesCLI, _ *expectation) []byte {
				replace(b, 0, 96, part(o.SharesData, 0, 96))
				lo, hi := pkRange(n, n-1)
				replace(b, lo, hi, part(o.SharesData, lo, hi))
				return b
			}, stepIs(spec_crypto.SharePoPStepRegistrationSignature)},
			{"reconstruction_before_proof", func(b []byte, _ *wire.KeySharesCLI, _ *expectation) []byte {
				lo, hi := pkRange(n, n-1)
				replace(b, lo, hi, part(o.SharesData, lo, hi))
				lo, hi = proofRange(n, 0)
				replace(b, lo, hi, part(o.SharesData, lo, hi))
				return b
			}, atReconstruction()},
			{"first_proof_in_operator_order", func(b []byte, _ *wire.KeySharesCLI, _ *expectation) []byte {
				for _, i := range []int{n - 1, 1} {
					lo, hi := proofRange(n, i)
					replace(b, lo, hi, part(o.SharesData, lo, hi))
				}
				return b
			}, stepIs(spec_crypto.SharePoPStepProof, ids[1])},
		}
		for _, c := range cases {
			t.Run(fmt.Sprintf("%d/%s", n, c.name), func(t *testing.T) {
				ks := cloneJSON(t, v.Keyshares)
				e := expectationOf(out, v)
				setSharesData(ks, c.mutate(sharesDataOf(t, ks), ks, &e))
				c.check(t, crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub))
				c.check(t, crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, out.Network))
			})
		}
	}
}

// Every reference bad encoding, put in place of a key or a signature of real shares data, is refused
// at the encoding step with the operator it belongs to.
func TestValidateKeysharesCLIEncodingVectorsInPayload(t *testing.T) {
	vs := loadPoPVectors(t)
	out := sharePoPCeremonies(t, 4, "hoodi", ksOwner, ksNonce, 2)
	v := out.Validators[0]
	ids := out.Committee.ids
	rng := rand.New(rand.NewSource(ceremonySeed)) //nolint:gosec // fixed seed
	for _, name := range encodingNames {
		enc := mustHex(t, vs.Encodings[name].Encoding)
		j := rng.Intn(4)
		var positions []string
		if len(enc) == 48 {
			positions = []string{shareKeyPosition, "validator_key"}
		} else {
			positions = []string{"signature", "proof"}
		}
		for _, pos := range positions {
			t.Run(name+"/"+pos, func(t *testing.T) {
				ks := cloneJSON(t, v.Keyshares)
				e := expectationOf(out, v)
				b := sharesDataOf(t, ks)
				switch pos {
				case shareKeyPosition:
					lo, hi := pkRange(4, j)
					put(b, lo, hi, enc)
				case "validator_key":
					e.valPub = hex.EncodeToString(enc)
					ks.Shares[0].ShareData.PublicKey = "0x" + e.valPub
					ks.Shares[0].Payload.PublicKey = "0x" + e.valPub
				case "signature":
					put(b, 0, 96, enc)
				case "proof":
					lo, hi := proofRange(4, j)
					put(b, lo, hi, enc)
				}
				setSharesData(ks, b)
				err := crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub)
				switch {
				case name == negatedG1Encoding && pos == shareKeyPosition:
					// A valid key in place of the real one: rejected at reconstruction, naming no operator.
					requireReconstruction(t, err)
				case name == negatedG1Encoding:
					requireStep(t, err, spec_crypto.SharePoPStepRegistrationSignature)
				case pos == shareKeyPosition || pos == "proof":
					requireStep(t, err, spec_crypto.SharePoPStepEncoding, ids[j])
				default:
					requireStep(t, err, spec_crypto.SharePoPStepEncoding)
				}
			})
		}
	}
}

func TestValidateKeysharesCLIItemCount(t *testing.T) {
	out := sharePoPCeremonies(t, 4, "hoodi", ksOwner, ksNonce, 2)
	v := out.Validators[0]
	e := expectationOf(out, v)
	t.Run("no_items", func(t *testing.T) {
		ks := cloneJSON(t, v.Keyshares)
		ks.Shares = nil
		for _, err := range []error{
			crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub),
			crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, out.Network),
		} {
			require.Error(t, err)
			require.Contains(t, err.Error(), "item")
		}
	})
	t.Run("two_items", func(t *testing.T) {
		ks := cloneJSON(t, v.Keyshares)
		ks.Shares = append(ks.Shares, cloneJSON(t, out.Validators[1].Keyshares).Shares[0])
		for _, err := range []error{
			crypto.ValidateKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub),
			crypto.ValidateSharePoPKeysharesCLI(ks, e.ops, e.owner, e.nonce, e.valPub, out.Network),
		} {
			require.Error(t, err)
			require.Contains(t, err.Error(), "item")
		}
	})
}

// ---- legacy items ----

func TestValidateKeysharesCLILegacy(t *testing.T) {
	owner := testAddress(0x33)
	// Real legacy output: the legacy file of a real ceremony. Across 2^16 the signed nonce wraps.
	for _, nonce := range []uint64{0, 65535, 65536, 65537} {
		t.Run(fmt.Sprintf("nonce_%d", nonce), func(t *testing.T) {
			c := testCommittee(t, 4)
			dd, ks, proofs, err := legacyCeremony(t, 4, "hoodi", owner, nonce)
			require.NoError(t, err)
			require.Equal(t, "v1.2.0", ks.Version)
			require.Len(t, sharesDataOf(t, ks), 96+304*4)
			require.Len(t, proofs, 4)
			require.Equal(t, nonce, ks.Shares[0].ShareData.OwnerNonce)
			require.NoError(t, crypto.ValidateKeysharesCLI(ks, c.specOps, owner, nonce, dd.PubKey))
		})
	}

	c := testCommittee(t, 4)
	dd, base, _, err := legacyCeremony(t, 4, "hoodi", owner, 9)
	require.NoError(t, err)
	check := func(t *testing.T, ks *wire.KeySharesCLI) error {
		return crypto.ValidateKeysharesCLI(ks, c.specOps, owner, 9, dd.PubKey)
	}
	require.NoError(t, check(t, base))
	hoodi := mustResolve(t, "hoodi")
	chain, contract := hoodi.ChainID, hoodi.ContractAddress
	cases := []struct {
		name   string
		mutate func(ks *wire.KeySharesCLI)
		check  func(*testing.T, error)
	}{
		{"claims_chainId", func(ks *wire.KeySharesCLI) { ks.Shares[0].ShareData.ChainID = &chain }, requireIs(crypto.ErrKeysharesDomainInLegacyItem)},
		{"claims_contractAddress", func(ks *wire.KeySharesCLI) { ks.Shares[0].ShareData.ContractAddress = &contract }, requireIs(crypto.ErrKeysharesDomainInLegacyItem)},
		{"claims_domain", func(ks *wire.KeySharesCLI) {
			ks.Shares[0].ShareData.ChainID, ks.Shares[0].ShareData.ContractAddress = &chain, &contract
		}, requireIs(crypto.ErrKeysharesDomainInLegacyItem)},
		{"v1.1.0", func(ks *wire.KeySharesCLI) { ks.Version = "v1.1.0" }, nil},
		{"version_v2.0.0", func(ks *wire.KeySharesCLI) { ks.Version = "v2.0.0" }, requireIs(crypto.ErrKeysharesDomainMissing)},
		{"version_v2.0.0_with_domain", func(ks *wire.KeySharesCLI) {
			ks.Version = "v2.0.0"
			ks.Shares[0].ShareData.ChainID, ks.Shares[0].ShareData.ContractAddress = &chain, &contract
		}, both(stepIs(spec_crypto.SharePoPStepLength), requireIs(crypto.ErrSharesDataLayout))},
		{"version_unknown", func(ks *wire.KeySharesCLI) { ks.Version = "v1.3.0" }, requireIs(wire.ErrUnknownKeysharesVersion)},
		{"pop_length", func(ks *wire.KeySharesCLI) { ks.Shares[0].Payload.SharesData += strings.Repeat("ab", 96*4) },
			both(requireIs(crypto.ErrSharesDataLayout), contains("shares data len is not correct"))},
		{"appended_signature", func(ks *wire.KeySharesCLI) {
			ks.Shares[0].Payload.SharesData += ks.Shares[0].Payload.SharesData[2 : 2+192]
		},
			contains("shares data len is not correct")},
		{"truncated", func(ks *wire.KeySharesCLI) {
			ks.Shares[0].Payload.SharesData = ks.Shares[0].Payload.SharesData[:len(ks.Shares[0].Payload.SharesData)-2]
		}, contains("shares data len is not correct")},
		{"signature_changed", func(ks *wire.KeySharesCLI) {
			b := []byte(ks.Shares[0].Payload.SharesData)
			if b[10] == '0' {
				b[10] = '1'
			} else {
				b[10] = '0'
			}
			ks.Shares[0].Payload.SharesData = string(b)
		}, func(t *testing.T, err error) { require.Error(t, err) }},
		{"no_items", func(ks *wire.KeySharesCLI) { ks.Shares = nil }, contains("item")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ks := cloneJSON(t, base)
			tc.mutate(ks)
			err := check(t, ks)
			if tc.check == nil {
				require.NoError(t, err)
			} else {
				tc.check(t, err)
			}
			require.NoError(t, check(t, cloneJSON(t, base)), "control after")
		})
	}

	// The released v1.1.0 fixture reads as before.
	t.Run("v1.1.0_fixture", func(t *testing.T) {
		ks := &wire.KeySharesCLI{}
		require.NoError(t, wire.LoadJSONFile("../validator/testdata/keyshares--valid.json", ks))
		require.Equal(t, "v1.1.0", ks.Version)
		pk := strings.TrimPrefix(ks.Shares[0].ShareData.PublicKey, "0x")
		require.NoError(t, crypto.ValidateKeysharesCLI(ks, ks.Shares[0].ShareData.Operators, common.HexToAddress(ks.Shares[0].ShareData.OwnerAddress), 100, pk))
		require.Error(t, crypto.ValidateKeysharesCLI(ks, ks.Shares[0].ShareData.Operators, common.HexToAddress(ks.Shares[0].ShareData.OwnerAddress), 101, pk))
	})
}

// Legacy shares data has the legacy layout only; reading it never uses bytes past the fixed widths.
func TestVerifyValidatorAtSharesDataFixedWidths(t *testing.T) {
	out := sharePoPCeremonies(t, 4, "hoodi", ksOwner, ksNonce, 1)
	v := out.Validators[0]
	legacy := part(v.SharesData, 0, 96+304*4)
	require.NoError(t, crypto.VerifyValidatorAtSharesData(out.Committee.ids, legacy, v.ValidatorPK))
	require.Error(t, crypto.VerifyValidatorAtSharesData(out.Committee.ids, v.SharesData, v.ValidatorPK))
	require.Error(t, crypto.VerifyValidatorAtSharesData(out.Committee.ids, append(legacy, 0), v.ValidatorPK))
	require.True(t, bytes.Equal(legacy, v.SharesData[:96+304*4]))
}
