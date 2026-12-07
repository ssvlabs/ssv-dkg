package validator_test

// Tests of the ceremony output readers on v2.0.0 output and on the legacy layout.
//
// The readers check a validator's deposit data, keyshares item and proofs together, and a ceremony
// directory as a whole: every per-validator file, the aggregated files of a bulk ceremony, and the
// agreement between them. A v2.0.0 item goes through the same checks as a single keyshares file
// (the five node steps, in order, after its recorded deployment and duplicated values), and each
// operator's proof must carry exactly the 256 ciphertext bytes of that operator in the shares data,
// read at fixed offsets in either layout. Valid inputs are real ceremony output; every negative is a
// minimal change of one, checked against an unchanged copy before and after.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

var (
	rdOwner = testAddress(0x41)
	g2Ident = append([]byte{0xc0}, make([]byte, 95)...)
)

const rdNonce = uint64(20)

func encAt(n, i int) (int, int)   { return 96 + 48*n + 256*i, 96 + 48*n + 256*(i+1) }
func pkAt(n, i int) (int, int)    { return 96 + 48*i, 96 + 48*(i+1) }
func proofAt(n, i int) (int, int) { return 96 + 304*n + 96*i, 96 + 304*n + 96*(i+1) }

func requireStep(t *testing.T, err error, step spec_crypto.SharePoPStep, op ...uint64) {
	t.Helper()
	require.Error(t, err)
	var spe *spec_crypto.SharePoPError
	require.True(t, errors.As(err, &spe), "not a shares data verification failure: %v", err)
	require.Equal(t, step, spe.Step, "step of: %v", err)
	require.Contains(t, err.Error(), step.String()+" step")
	if len(op) == 1 {
		require.True(t, spe.HasOperatorID, "no operator in: %v", err)
		require.Equal(t, op[0], spe.OperatorID)
		require.Contains(t, err.Error(), fmt.Sprintf("operator %d", op[0]))
	} else {
		require.False(t, spe.HasOperatorID, "unexpected operator in: %v", err)
	}
}

func stepIs(step spec_crypto.SharePoPStep, op ...uint64) func(*testing.T, error) {
	return func(t *testing.T, err error) { t.Helper(); requireStep(t, err, step, op...) }
}

// atReconstruction requires the reconstruction step and no operator: from the share keys alone a
// reader cannot tell which of them is wrong.
func atReconstruction() func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		requireStep(t, err, spec_crypto.SharePoPStepReconstruction)
		require.NotRegexp(t, `operator \d`, err.Error())
	}
}

func isErr(target error) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		require.True(t, errors.Is(err, target), "want %v, got %v", target, err)
	}
}

func hasText(s string) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		require.Contains(t, err.Error(), s)
	}
}

func allOf(fs ...func(*testing.T, error)) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		for _, f := range fs {
			f(t, err)
		}
	}
}

func sharesDataHex(b []byte) string { return "0x" + hex.EncodeToString(b) }

func decodeSharesData(t *testing.T, item *wire.Data) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(item.Payload.SharesData, "0x"))
	require.NoError(t, err)
	return b
}

// ---- extraction at fixed offsets ----

func TestGetEncryptedShareFromSharesdataFixedWidth(t *testing.T) {
	for _, n := range []int{4, 7, 10, 13} {
		t.Run(fmt.Sprintf("%d", n), func(t *testing.T) {
			out := sharePoPCeremonies(t, n, "hoodi", rdOwner, rdNonce, 1)
			v := out.Validators[0]
			ops := out.Committee.specOps
			pop := v.SharesData
			legacy := append([]byte(nil), pop[:96+304*n]...)
			require.Len(t, pop, 96+400*n)
			for i, op := range ops {
				lo, hi := encAt(n, i)
				for name, b := range map[string][]byte{"pop": pop, "legacy": legacy} {
					enc, err := validator.GetEncryptedShareFromSharesdata(b, ops, op.ID)
					require.NoError(t, err, name)
					require.Len(t, enc, 256, name)
					require.Equal(t, pop[lo:hi], enc, name)
					// The full ciphertext slice equals the operator's RSA-signed proof ciphertext.
					require.Equal(t, v.Proofs[i].Proof.EncryptedShare, enc, name)
					pk, err := validator.GetSharePubKeyFromSharesdata(b, ops, op.ID)
					require.NoError(t, err, name)
					plo, phi := pkAt(n, i)
					require.Equal(t, pop[plo:phi], pk, name)
					require.Equal(t, v.Proofs[i].Proof.SharePubKey, pk, name)
				}
			}
			// Bytes appended to either layout cannot widen a ciphertext: the length is refused.
			for name, b := range map[string][]byte{
				"pop_plus_signature":    append(append([]byte(nil), pop...), pop[:96]...),
				"legacy_plus_signature": append(append([]byte(nil), legacy...), pop[:96]...),
				"pop_minus_one":         pop[:len(pop)-1],
				"legacy_plus_one":       append(append([]byte(nil), legacy...), 0),
				"empty":                 nil,
			} {
				_, err := validator.GetEncryptedShareFromSharesdata(b, ops, ops[0].ID)
				require.Error(t, err, name)
				_, err = validator.GetSharePubKeyFromSharesdata(b, ops, ops[0].ID)
				require.Error(t, err, name)
			}
			_, err := validator.GetEncryptedShareFromSharesdata(pop, ops, 100000)
			require.Error(t, err)
		})
	}
}

// ---- proofs against the shares data ----

func TestValidateSignedProofsSharePoP(t *testing.T) {
	rng := rand.New(rand.NewSource(ceremonySeed)) //nolint:gosec // fixed seed
	for _, size := range []struct {
		n   int
		net string
	}{{4, "hoodi"}, {7, "hoodi-stage"}} {
		n := size.n
		out := sharePoPCeremonies(t, n, size.net, rdOwner, rdNonce, 2)
		v, other := out.Validators[0], out.Validators[1]
		j := rng.Intn(n)
		ksOf := func(t *testing.T) *wire.KeySharesCLI { return cloneJSON(t, v.Keyshares) }
		cases := []struct {
			name   string
			mutate func(ks *wire.KeySharesCLI, proofs []*wire.SignedProof) []*wire.SignedProof
		}{
			{"proof_ciphertext_byte_changed", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				p[j].Proof.EncryptedShare[rng.Intn(256)] ^= 0x01
				return p
			}},
			{"proof_ciphertext_with_share_proof_appended", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				lo, hi := proofAt(n, j)
				p[j].Proof.EncryptedShare = append(p[j].Proof.EncryptedShare, v.SharesData[lo:hi]...)
				return p
			}},
			{"proof_ciphertext_truncated", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				p[j].Proof.EncryptedShare = p[j].Proof.EncryptedShare[:255]
				return p
			}},
			{"shares_data_ciphertext_changed", func(ks *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				b := decodeSharesData(t, ks.Shares[0])
				lo, _ := encAt(n, j)
				b[lo] ^= 0x01
				ks.Shares[0].Payload.SharesData = sharesDataHex(b)
				return p
			}},
			{"proofs_swapped", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				p[0], p[1] = p[1], p[0]
				return p
			}},
			{"proofs_of_other_ceremony", func(_ *wire.KeySharesCLI, _ []*wire.SignedProof) []*wire.SignedProof {
				return cloneJSON(t, other.Proofs)
			}},
			{"one_proof_of_other_ceremony", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				p[j] = cloneJSON(t, other.Proofs[j])
				return p
			}},
			{"proof_missing", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof { return p[:n-1] }},
			{"proof_share_key_changed", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				p[j].Proof.SharePubKey = append([]byte(nil), other.Proofs[j].Proof.SharePubKey...)
				return p
			}},
			{"proof_owner_changed", func(_ *wire.KeySharesCLI, p []*wire.SignedProof) []*wire.SignedProof {
				p[j].Proof.Owner = testAddress(0x99)
				return p
			}},
		}
		t.Run(fmt.Sprintf("%d/valid", n), func(t *testing.T) {
			require.NoError(t, validator.ValidateSignedProofs(ksOf(t), cloneJSON(t, v.Proofs)))
		})
		for _, c := range cases {
			t.Run(fmt.Sprintf("%d/%s", n, c.name), func(t *testing.T) {
				require.NoError(t, validator.ValidateSignedProofs(ksOf(t), cloneJSON(t, v.Proofs)), "control")
				ks := ksOf(t)
				proofs := c.mutate(ks, cloneJSON(t, v.Proofs))
				require.Error(t, validator.ValidateSignedProofs(ks, proofs))
				require.NoError(t, validator.ValidateSignedProofs(ksOf(t), cloneJSON(t, v.Proofs)), "control after")
			})
		}
	}
}

// ---- ValidateResults on v2.0.0 output ----

// resultsInput is the input of ValidateResults for a ceremony output.
type resultsInput struct {
	deposit  []*wire.DepositDataCLI
	ks       *wire.KeySharesCLI
	proofs   [][]*wire.SignedProof
	count    int
	owner    common.Address
	nonce    uint64
	withdraw common.Address
}

func inputOf(t *testing.T, out *ceremonyOutput) *resultsInput {
	in := &resultsInput{
		ks:       &wire.KeySharesCLI{Version: sharePoPVersion, CreatedAt: out.Validators[0].Keyshares.CreatedAt},
		count:    len(out.Validators),
		owner:    out.Owner,
		nonce:    out.Nonce,
		withdraw: out.Withdraw,
	}
	for _, v := range out.Validators {
		in.deposit = append(in.deposit, cloneJSON(t, v.Deposit))
		in.ks.Shares = append(in.ks.Shares, cloneJSON(t, v.Keyshares).Shares[0])
		in.proofs = append(in.proofs, cloneJSON(t, v.Proofs))
	}
	return in
}

func (in *resultsInput) validate() error {
	return validator.ValidateResults(in.deposit, in.ks, in.proofs, in.count, in.owner, in.nonce, in.withdraw)
}

func TestValidateResultsSharePoP(t *testing.T) {
	rng := rand.New(rand.NewSource(ceremonySeed)) //nolint:gosec // fixed seed
	for _, shape := range []struct {
		n, count int
		net      string
	}{{4, 1, "hoodi"}, {7, 3, "hoodi-stage"}} {
		n := shape.n
		out := sharePoPCeremonies(t, n, shape.net, rdOwner, rdNonce, shape.count)
		otherKeys := sharePoPCeremonies(t, n, shape.net, rdOwner, rdNonce+100, 1).Validators[0]
		ids := out.Committee.ids
		k := rng.Intn(shape.count)
		j := rng.Intn(n)
		otherNet := map[string]string{"hoodi": "hoodi-stage", "hoodi-stage": "hoodi"}[shape.net]
		name := fmt.Sprintf("%d_operators/%d_validators", n, shape.count)
		t.Run(name+"/valid", func(t *testing.T) {
			require.NoError(t, inputOf(t, out).validate())
			net, err := crypto.SharePoPKeysharesNetwork(out.Validators[0].Keyshares.Shares[0])
			require.NoError(t, err)
			require.Equal(t, shape.net, net.Name)
			full, err := crypto.ResolveNetwork(shape.net)
			require.NoError(t, err)
			in := inputOf(t, out)
			require.NoError(t, validator.ValidateSharePoPResults(in.deposit, in.ks, in.proofs, in.count, in.owner, in.nonce, in.withdraw, full))
			wrong, err := crypto.ResolveNetwork(otherNet)
			require.NoError(t, err)
			isErr(crypto.ErrKeysharesNetwork)(t, validator.ValidateSharePoPResults(in.deposit, in.ks, in.proofs, in.count, in.owner, in.nonce, in.withdraw, wrong))
		})
		item := func(in *resultsInput) *wire.Data { return in.ks.Shares[k] }
		setBytes := func(t *testing.T, in *resultsInput, f func(b []byte) []byte) {
			item(in).Payload.SharesData = sharesDataHex(f(decodeSharesData(t, item(in))))
		}
		cases := []struct {
			name   string
			mutate func(t *testing.T, in *resultsInput)
			check  func(*testing.T, error)
		}{
			{"version_v1.2.0", func(_ *testing.T, in *resultsInput) { in.ks.Version = wire.KeysharesVersionV120 }, isErr(crypto.ErrKeysharesDomainInLegacyItem)},
			{"version_unknown", func(_ *testing.T, in *resultsInput) { in.ks.Version = "v2.1.0" }, isErr(wire.ErrUnknownKeysharesVersion)},
			{"chainId_absent", func(_ *testing.T, in *resultsInput) { item(in).ShareData.ChainID = nil }, isErr(crypto.ErrKeysharesDomainMissing)},
			{"contractAddress_absent", func(_ *testing.T, in *resultsInput) { item(in).ShareData.ContractAddress = nil }, isErr(crypto.ErrKeysharesDomainMissing)},
			{"contradictory_domain", func(_ *testing.T, in *resultsInput) {
				one := uint64(1)
				item(in).ShareData.ChainID = &one
			}, isErr(crypto.ErrKeysharesNetwork)},
			{"other_deployment", func(t *testing.T, in *resultsInput) {
				o, err := crypto.ResolveNetwork(otherNet)
				require.NoError(t, err)
				a := o.ContractAddress
				item(in).ShareData.ContractAddress = &a
			}, func(t *testing.T, err error) {
				if shape.count == 1 {
					requireStep(t, err, spec_crypto.SharePoPStepProof, ids[0])
				} else {
					// One item of a bulk ceremony on another deployment.
					isErr(crypto.ErrKeysharesNetwork)(t, err)
				}
			}},
			{"legacy_bytes", func(t *testing.T, in *resultsInput) { setBytes(t, in, func(b []byte) []byte { return b[:96+304*n] }) },
				allOf(stepIs(spec_crypto.SharePoPStepLength), isErr(crypto.ErrSharesDataLayout))},
			{"appended_signature", func(t *testing.T, in *resultsInput) {
				setBytes(t, in, func(b []byte) []byte { return append(b, b[:96]...) })
			}, stepIs(spec_crypto.SharePoPStepLength)},
			{"empty_shares_data", func(t *testing.T, in *resultsInput) { setBytes(t, in, func([]byte) []byte { return nil }) },
				stepIs(spec_crypto.SharePoPStepLength)},
			{"malformed_hex", func(_ *testing.T, in *resultsInput) { item(in).Payload.SharesData += "z" }, isErr(crypto.ErrKeysharesFormat)},
			{"signature_identity", func(t *testing.T, in *resultsInput) {
				setBytes(t, in, func(b []byte) []byte { copy(b[:96], g2Ident); return b })
			}, stepIs(spec_crypto.SharePoPStepEncoding)},
			{"signature_of_other_ceremony", func(t *testing.T, in *resultsInput) {
				setBytes(t, in, func(b []byte) []byte { copy(b[:96], otherKeys.SharesData[:96]); return b })
			}, stepIs(spec_crypto.SharePoPStepRegistrationSignature)},
			{"share_key_unused_point", func(t *testing.T, in *resultsInput) {
				setBytes(t, in, func(b []byte) []byte { lo, hi := pkAt(n, n-1); copy(b[lo:hi], otherKeys.SharesData[lo:hi]); return b })
			}, atReconstruction()},
			{"proof_of_other_ceremony", func(t *testing.T, in *resultsInput) {
				setBytes(t, in, func(b []byte) []byte { lo, hi := proofAt(n, j); copy(b[lo:hi], otherKeys.SharesData[lo:hi]); return b })
			}, stepIs(spec_crypto.SharePoPStepProof, ids[j])},
			{"ciphertext_changed_in_both", func(t *testing.T, in *resultsInput) {
				setBytes(t, in, func(b []byte) []byte { lo, _ := encAt(n, j); b[lo+5] ^= 0x10; return b })
				in.proofs[k][j].Proof.EncryptedShare[5] ^= 0x10
			}, stepIs(spec_crypto.SharePoPStepProof, ids[j])},
			{"proof_ciphertext_changed", func(_ *testing.T, in *resultsInput) { in.proofs[k][j].Proof.EncryptedShare[7] ^= 0x01 },
				hasText("encrypted share")},
			{"owner_other", func(_ *testing.T, in *resultsInput) { in.owner = testAddress(0x99) }, isErr(crypto.ErrKeysharesMismatch)},
			{"nonce_other", func(_ *testing.T, in *resultsInput) { in.nonce++ }, isErr(crypto.ErrKeysharesMismatch)},
			{"owner_lowercase_in_item", func(_ *testing.T, in *resultsInput) {
				item(in).ShareData.OwnerAddress = strings.ToLower(item(in).ShareData.OwnerAddress)
			}, isErr(crypto.ErrKeysharesMismatch)},
			{"payload_key_uppercase", func(_ *testing.T, in *resultsInput) {
				item(in).Payload.PublicKey = "0x" + strings.ToUpper(strings.TrimPrefix(item(in).Payload.PublicKey, "0x"))
			}, func(t *testing.T, err error) { require.Error(t, err) }},
			{"data_operators_swapped", func(_ *testing.T, in *resultsInput) {
				ops := item(in).ShareData.Operators
				ops[0], ops[1] = ops[1], ops[0]
			}, isErr(crypto.ErrKeysharesMismatch)},
			{"payload_ids_swapped", func(_ *testing.T, in *resultsInput) {
				ids := item(in).Payload.OperatorIDs
				ids[0], ids[1] = ids[1], ids[0]
			}, isErr(crypto.ErrKeysharesMismatch)},
			{"deposit_of_other_validator", func(t *testing.T, in *resultsInput) { in.deposit[k] = cloneJSON(t, otherKeys.Deposit) },
				func(t *testing.T, err error) { require.Error(t, err) }},
			{"proofs_of_other_validator", func(t *testing.T, in *resultsInput) { in.proofs[k] = cloneJSON(t, otherKeys.Proofs) },
				func(t *testing.T, err error) { require.Error(t, err) }},
			{"item_of_other_validator", func(t *testing.T, in *resultsInput) { in.ks.Shares[k] = cloneJSON(t, otherKeys.Keyshares).Shares[0] },
				func(t *testing.T, err error) { require.Error(t, err) }},
		}
		if shape.count > 1 {
			hoodiItem := sharePoPCeremonies(t, n, otherNet, rdOwner, rdNonce+1, 1).Validators[0]
			cases = append(cases,
				struct {
					name   string
					mutate func(t *testing.T, in *resultsInput)
					check  func(*testing.T, error)
				}{"validator_of_other_deployment", func(t *testing.T, in *resultsInput) {
					// A real validator of the other deployment, same owner and nonce, in place of the
					// second: each item is valid on its own, the directory is not one ceremony.
					in.deposit[1] = cloneJSON(t, hoodiItem.Deposit)
					in.ks.Shares[1] = cloneJSON(t, hoodiItem.Keyshares).Shares[0]
					in.proofs[1] = cloneJSON(t, hoodiItem.Proofs)
				}, isErr(crypto.ErrKeysharesNetwork)},
				struct {
					name   string
					mutate func(t *testing.T, in *resultsInput)
					check  func(*testing.T, error)
				}{"validators_swapped", func(_ *testing.T, in *resultsInput) {
					in.deposit[0], in.deposit[1] = in.deposit[1], in.deposit[0]
					in.ks.Shares[0], in.ks.Shares[1] = in.ks.Shares[1], in.ks.Shares[0]
					in.proofs[0], in.proofs[1] = in.proofs[1], in.proofs[0]
				}, isErr(crypto.ErrKeysharesMismatch)},
				struct {
					name   string
					mutate func(t *testing.T, in *resultsInput)
					check  func(*testing.T, error)
				}{"validator_repeated", func(t *testing.T, in *resultsInput) {
					in.deposit[1] = cloneJSON(t, in.deposit[0])
					in.ks.Shares[1] = cloneJSON(t, in.ks.Shares[0])
					in.proofs[1] = cloneJSON(t, in.proofs[0])
				}, hasText("duplicate")},
			)
		}
		for _, c := range cases {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				require.NoError(t, inputOf(t, out).validate(), "control")
				in := inputOf(t, out)
				c.mutate(t, in)
				c.check(t, in.validate())
				require.NoError(t, inputOf(t, out).validate(), "control after")
			})
		}
	}
}

// ---- directories ----

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

// writeCeremonyDir writes a ceremony directory as the initiator lays it out: one directory per
// validator named by nonce and validator key, and aggregated files for more than one validator.
func writeCeremonyDir(t *testing.T, dir string, out *ceremonyOutput) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o750))
	agg := &wire.KeySharesCLI{Version: sharePoPVersion, CreatedAt: out.Validators[0].Keyshares.CreatedAt}
	var deposits []*wire.DepositDataCLI
	var proofs [][]*wire.SignedProof
	for _, v := range out.Validators {
		sub := filepath.Join(dir, fmt.Sprintf("%06d-0x%s", v.Nonce, v.Deposit.PubKey))
		require.NoError(t, os.Mkdir(sub, 0o750))
		writeJSON(t, filepath.Join(sub, "deposit_data.json"), []*wire.DepositDataCLI{v.Deposit})
		writeJSON(t, filepath.Join(sub, "keyshares.json"), v.Keyshares)
		writeJSON(t, filepath.Join(sub, "proofs.json"), v.Proofs)
		agg.Shares = append(agg.Shares, v.Keyshares.Shares[0])
		deposits = append(deposits, v.Deposit)
		proofs = append(proofs, v.Proofs)
	}
	if len(out.Validators) > 1 {
		writeJSON(t, filepath.Join(dir, "deposit_data.json"), deposits)
		writeJSON(t, filepath.Join(dir, "keyshares.json"), agg)
		writeJSON(t, filepath.Join(dir, "proofs.json"), proofs)
	}
}

// editJSON rewrites a JSON file through a generic tree, so that members can be changed, removed or
// given values the Go types cannot hold.
func editJSON(t *testing.T, path string, f func(v any) any) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test-only path from trusted caller
	require.NoError(t, err)
	var v any
	require.NoError(t, json.Unmarshal(b, &v))
	b, err = json.Marshal(f(v))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

// validatorDirs returns the per-validator directories of dir in name order.
func validatorDirs(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

func itemData(v any, i int) map[string]any {
	return v.(map[string]any)["shares"].([]any)[i].(map[string]any)["data"].(map[string]any)
}

func itemPayload(v any, i int) map[string]any {
	return v.(map[string]any)["shares"].([]any)[i].(map[string]any)["payload"].(map[string]any)
}

// dirHash hashes every file of dir with its path.
func dirHash(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p) //nolint:gosec // path walked inside the test's own directory
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		_, _ = fmt.Fprintf(h, "%s\x00%x\x00", rel, sha256.Sum256(b))
		return nil
	}))
	return hex.EncodeToString(h.Sum(nil))
}

func TestValidateResultsDirSharePoP(t *testing.T) {
	rng := rand.New(rand.NewSource(ceremonySeed)) //nolint:gosec // fixed seed
	single := sharePoPCeremonies(t, 4, "hoodi", rdOwner, rdNonce, 1)
	bulk := sharePoPCeremonies(t, 7, "hoodi-stage", rdOwner, rdNonce, 3)
	stage, err := crypto.ResolveNetwork("hoodi-stage")
	require.NoError(t, err)
	legacyDD, legacyKS, legacyProofs, err := legacyCeremony(t, 7, "hoodi-stage", rdOwner, rdNonce+1)
	require.NoError(t, err)
	k := 1 + rng.Intn(2) // a validator of the bulk ceremony other than the first

	type dirCase struct {
		name  string
		out   *ceremonyOutput
		edit  func(t *testing.T, dir string)
		check func(*testing.T, error)
	}
	n7ids := bulk.Committee.ids
	cases := []dirCase{
		{"single/valid", single, nil, nil},
		{"bulk/valid", bulk, nil, nil},
		{"single/version_v1.2.0", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = wire.KeysharesVersionV120; return v })
		}, isErr(crypto.ErrKeysharesDomainInLegacyItem)},
		{"single/version_unknown", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = "v2.0.1"; return v })
		}, isErr(wire.ErrUnknownKeysharesVersion)},
		{"bulk/aggregate_version_v1.2.0", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = wire.KeysharesVersionV120; return v })
		}, hasText("version")},
		{"bulk/validator_version_v1.2.0", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = wire.KeysharesVersionV120; return v })
		}, hasText("version")},
		{"bulk/validator_version_unknown", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = "v3.0.0"; return v })
		}, isErr(wire.ErrUnknownKeysharesVersion)},
		{"single/chainId_absent", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { delete(itemData(v, 0), "chainId"); return v })
		}, isErr(crypto.ErrKeysharesDomainMissing)},
		{"single/chainId_null", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { itemData(v, 0)["chainId"] = nil; return v })
		}, isErr(wire.ErrInvalidChainID)},
		{"single/chainId_string", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { itemData(v, 0)["chainId"] = "560048"; return v })
		}, isErr(wire.ErrInvalidChainID)},
		{"single/contractAddress_lowercase", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any {
				d := itemData(v, 0)
				d["contractAddress"] = strings.ToLower(d["contractAddress"].(string))
				return v
			})
		}, isErr(wire.ErrInvalidContractAddress)},
		{"single/contractAddress_absent", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { delete(itemData(v, 0), "contractAddress"); return v })
		}, isErr(crypto.ErrKeysharesDomainMissing)},
		{"single/other_deployment", single, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any {
				itemData(v, 0)["contractAddress"] = stage.ContractAddress.Hex()
				return v
			})
		}, stepIs(spec_crypto.SharePoPStepProof, single.Committee.ids[0])},
		{"bulk/validator_chainId_absent_everywhere", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { delete(itemData(v, 0), "chainId"); return v })
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { delete(itemData(v, k), "chainId"); return v })
		}, isErr(crypto.ErrKeysharesDomainMissing)},
		{"bulk/aggregate_item_other_deployment", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any {
				itemData(v, k)["contractAddress"] = "0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"
				return v
			})
		}, hasText("does not match aggregated")},
		{"bulk/aggregate_shares_data_differs", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any {
				p := itemPayload(v, k)
				s := []byte(p["sharesData"].(string))
				s[len(s)-1] = map[bool]byte{true: '1', false: '0'}[s[len(s)-1] == '0']
				p["sharesData"] = string(s)
				return v
			})
		}, hasText("does not match aggregated")},
		{"bulk/aggregate_proofs_differ", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(dir, "proofs.json"), func(v any) any {
				l := v.([]any)
				l[k], l[0] = l[0], l[k]
				return v
			})
		}, hasText("does not match aggregated")},
		{"bulk/mixed_layouts", bulk, func(t *testing.T, dir string) {
			// A real legacy validator, same owner and nonce, in place of the second.
			sub := validatorDirs(t, dir)[1]
			require.NoError(t, os.RemoveAll(sub))
			sub = filepath.Join(dir, fmt.Sprintf("%06d-0x%s", rdNonce+1, legacyDD.PubKey))
			require.NoError(t, os.Mkdir(sub, 0o750))
			writeJSON(t, filepath.Join(sub, "deposit_data.json"), []*wire.DepositDataCLI{legacyDD})
			writeJSON(t, filepath.Join(sub, "keyshares.json"), legacyKS)
			writeJSON(t, filepath.Join(sub, "proofs.json"), legacyProofs)
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any {
				var item any
				b, _ := json.Marshal(legacyKS.Shares[0])
				_ = json.Unmarshal(b, &item)
				v.(map[string]any)["shares"].([]any)[1] = item
				return v
			})
			editJSON(t, filepath.Join(dir, "deposit_data.json"), func(v any) any {
				var d any
				b, _ := json.Marshal(legacyDD)
				_ = json.Unmarshal(b, &d)
				v.([]any)[1] = d
				return v
			})
			editJSON(t, filepath.Join(dir, "proofs.json"), func(v any) any {
				var p any
				b, _ := json.Marshal(legacyProofs)
				_ = json.Unmarshal(b, &p)
				v.([]any)[1] = p
				return v
			})
		}, hasText("version")},
		{"bulk/legacy_bytes_everywhere", bulk, func(t *testing.T, dir string) {
			cut := func(p map[string]any) { p["sharesData"] = p["sharesData"].(string)[:2+2*(96+304*7)] }
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { cut(itemPayload(v, 0)); return v })
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { cut(itemPayload(v, k)); return v })
		}, allOf(stepIs(spec_crypto.SharePoPStepLength), isErr(crypto.ErrSharesDataLayout))},
		{"bulk/appended_signature_everywhere", bulk, func(t *testing.T, dir string) {
			add := func(p map[string]any) { s := p["sharesData"].(string); p["sharesData"] = s + s[2:2+192] }
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { add(itemPayload(v, 0)); return v })
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { add(itemPayload(v, k)); return v })
		}, stepIs(spec_crypto.SharePoPStepLength)},
		{"bulk/empty_shares_data_everywhere", bulk, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { itemPayload(v, 0)["sharesData"] = "0x"; return v })
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { itemPayload(v, k)["sharesData"] = "0x"; return v })
		}, stepIs(spec_crypto.SharePoPStepLength)},
		{"bulk/proof_swapped_everywhere", bulk, func(t *testing.T, dir string) {
			swap := func(p map[string]any) {
				b, err := hex.DecodeString(strings.TrimPrefix(p["sharesData"].(string), "0x"))
				require.NoError(t, err)
				lo0, hi0 := proofAt(7, 0)
				lo1, hi1 := proofAt(7, 1)
				x := append([]byte(nil), b[lo0:hi0]...)
				copy(b[lo0:hi0], b[lo1:hi1])
				copy(b[lo1:hi1], x)
				p["sharesData"] = sharesDataHex(b)
			}
			editJSON(t, filepath.Join(validatorDirs(t, dir)[k], "keyshares.json"), func(v any) any { swap(itemPayload(v, 0)); return v })
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { swap(itemPayload(v, k)); return v })
		}, stepIs(spec_crypto.SharePoPStepProof, n7ids[0])},
		{"bulk/directory_nonce_differs", bulk, func(t *testing.T, dir string) {
			sub := validatorDirs(t, dir)[2]
			base := filepath.Base(sub)
			require.NoError(t, os.Rename(sub, filepath.Join(dir, fmt.Sprintf("%06d", rdNonce+9)+base[6:])))
		}, hasText("nonce")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ceremony")
			writeCeremonyDir(t, dir, c.out)
			count := len(c.out.Validators)
			require.NoError(t, validator.ValidateResultsDir(dir, count, c.out.Owner, c.out.Nonce, c.out.Withdraw), "control")
			if c.edit != nil {
				c.edit(t, dir)
			}
			before := dirHash(t, dir)
			err := validator.ValidateResultsDir(dir, count, c.out.Owner, c.out.Nonce, c.out.Withdraw)
			if c.check == nil {
				require.NoError(t, err)
			} else {
				c.check(t, err)
			}
			// Reading leaves the directory as it was, and a repeated read gives the same verdict.
			require.Equal(t, before, dirHash(t, dir))
			again := validator.ValidateResultsDir(dir, count, c.out.Owner, c.out.Nonce, c.out.Withdraw)
			require.Equal(t, err == nil, again == nil)
		})
	}
	t.Run("empty_directory", func(t *testing.T) {
		dir := t.TempDir()
		require.Error(t, validator.ValidateResultsDir(dir, 1, rdOwner, rdNonce, single.Withdraw))
	})
}

// ---- legacy directories ----

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		b, err := os.ReadFile(p) //nolint:gosec // path walked inside the test's own copy source
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	}))
}

func TestValidateResultsDirLegacy(t *testing.T) {
	owner := common.HexToAddress("0x5cc0dde14e7256340cc820415a6022a7d1c93a35")
	withdraw := common.HexToAddress("0x5cC0DdE14E7256340CC820415a6022a7d1c93A35")
	hoodi, err := crypto.ResolveNetwork("hoodi")
	require.NoError(t, err)
	cases := []struct {
		name  string
		src   string
		count int
		edit  func(t *testing.T, dir string)
		check func(*testing.T, error)
	}{
		{"valid-1", "testdata/results--valid-1", 1, nil, nil},
		{"valid-3", "testdata/results--valid-3", 3, nil, nil},
		{"valid-1/claims_domain", "testdata/results--valid-1", 1, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any {
				itemData(v, 0)["chainId"] = hoodi.ChainID
				itemData(v, 0)["contractAddress"] = hoodi.ContractAddress.Hex()
				return v
			})
		}, isErr(crypto.ErrKeysharesDomainInLegacyItem)},
		{"valid-1/claims_chainId", "testdata/results--valid-1", 1, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { itemData(v, 0)["chainId"] = hoodi.ChainID; return v })
		}, isErr(crypto.ErrKeysharesDomainInLegacyItem)},
		{"valid-1/version_v2.0.0", "testdata/results--valid-1", 1, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = sharePoPVersion; return v })
		}, isErr(crypto.ErrKeysharesDomainMissing)},
		{"valid-1/version_v2.0.0_with_domain", "testdata/results--valid-1", 1, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any {
				v.(map[string]any)["version"] = sharePoPVersion
				itemData(v, 0)["chainId"] = hoodi.ChainID
				itemData(v, 0)["contractAddress"] = hoodi.ContractAddress.Hex()
				return v
			})
		}, allOf(stepIs(spec_crypto.SharePoPStepLength), isErr(crypto.ErrSharesDataLayout))},
		{"valid-1/version_unknown", "testdata/results--valid-1", 1, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = "v9.9.9"; return v })
		}, isErr(wire.ErrUnknownKeysharesVersion)},
		{"valid-1/pop_length", "testdata/results--valid-1", 1, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[0], "keyshares.json"), func(v any) any {
				p := itemPayload(v, 0)
				p["sharesData"] = p["sharesData"].(string) + strings.Repeat("ab", 96*13)
				return v
			})
		}, isErr(crypto.ErrSharesDataLayout)},
		{"valid-3/validator_version_v2.0.0", "testdata/results--valid-3", 3, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[1], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = sharePoPVersion; return v })
		}, hasText("version")},
		// Both legacy versions are one layout; a directory mixing them reads as it always has.
		{"valid-3/validator_version_v1.2.0", "testdata/results--valid-3", 3, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(validatorDirs(t, dir)[1], "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = wire.KeysharesVersionV120; return v })
		}, nil},
		{"valid-3/aggregate_version_v1.2.0", "testdata/results--valid-3", 3, func(t *testing.T, dir string) {
			editJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) any { v.(map[string]any)["version"] = wire.KeysharesVersionV120; return v })
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), filepath.Base(c.src))
			copyTree(t, c.src, dir)
			require.NoError(t, validator.ValidateResultsDir(dir, c.count, owner, 2731, withdraw), "control")
			if c.edit != nil {
				c.edit(t, dir)
			}
			err := validator.ValidateResultsDir(dir, c.count, owner, 2731, withdraw)
			if c.check == nil {
				require.NoError(t, err)
			} else {
				c.check(t, err)
			}
		})
	}
	// The source fixtures are only read.
	for _, src := range []string{"testdata/results--valid-1", "testdata/results--valid-3"} {
		b, err := os.ReadFile(filepath.Join(validatorDirs(t, src)[0], "keyshares.json"))
		require.NoError(t, err)
		require.False(t, bytes.Contains(b, []byte("chainId")))
	}
}
