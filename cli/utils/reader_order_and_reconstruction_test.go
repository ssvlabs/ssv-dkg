package utils_test

// Tests of two reader rules for v2.0.0 ceremony directories, on the output of real ceremonies:
//
//   - A share key that does not fit the polynomial is rejected at the reconstruction step, and the
//     error names no operator: from the share keys alone a reader cannot tell which key is wrong.
//     This holds for a key inside the interpolation base and for one outside it, on every reader
//     path and in the verify command's output.
//   - The validator directories are read in the order of the owner nonce their names carry, so a
//     bulk directory whose nonces cross a decimal width (999999, 1000000) verifies.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"

	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// requireReconstructionNoOperator requires a failure at the reconstruction step whose error names
// no operator.
func requireReconstructionNoOperator(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var spe *spec_crypto.SharePoPError
	require.True(t, errors.As(err, &spe), "not a shares data verification failure: %v", err)
	require.Equal(t, spec_crypto.SharePoPStepReconstruction, spe.Step, "step of: %v", err)
	require.False(t, spe.HasOperatorID, "operator in: %v", err)
	require.Contains(t, err.Error(), "reconstruction step")
	require.NotRegexp(t, `operator \d`, err.Error())
}

// flipShareKeySign returns a copy of out whose first validator has the sign bit of share key j
// flipped: still a valid group point, but not the operator's share key.
func flipShareKeySign(t *testing.T, out *ceremonyOutput, j int) *ceremonyOutput {
	t.Helper()
	cp := *out
	cp.Validators = append([]*validatorOutput(nil), out.Validators...)
	v := *out.Validators[0]
	v.Keyshares = cloneJSON(t, out.Validators[0].Keyshares)
	b := append([]byte(nil), v.SharesData...)
	b[96+48*j] ^= 0x20
	v.SharesData = b
	v.Keyshares.Shares[0].Payload.SharesData = "0x" + fmt.Sprintf("%x", b)
	cp.Validators[0] = &v
	return &cp
}

// aggregate returns the aggregated files of out, in nonce order.
func aggregate(out *ceremonyOutput) ([]*wire.DepositDataCLI, *wire.KeySharesCLI, [][]*wire.SignedProof) {
	ks := &wire.KeySharesCLI{Version: sharePoPVersion, CreatedAt: out.Validators[0].Keyshares.CreatedAt}
	var deposits []*wire.DepositDataCLI
	var proofs [][]*wire.SignedProof
	for _, v := range out.Validators {
		deposits = append(deposits, v.Deposit)
		ks.Shares = append(ks.Shares, v.Keyshares.Shares[0])
		proofs = append(proofs, v.Proofs)
	}
	return deposits, ks, proofs
}

// verifyDir writes out to a fresh directory and returns the verdicts of ValidateResultsDir and of the
// verify command on it.
func verifyDir(t *testing.T, out *ceremonyOutput, edit func(t *testing.T, dir string)) (dirErr, cliErr error) {
	t.Helper()
	work := t.TempDir()
	dir := filepath.Join(work, "ceremony")
	writeCeremony(t, dir, out)
	if edit != nil {
		edit(t, dir)
	}
	dirErr = validator.ValidateResultsDir(dir, len(out.Validators), out.Owner, out.Nonce, out.Withdraw)
	t.Chdir(work)
	cliErr = runVerify(t, "ceremony", len(out.Validators), out.Owner, out.Nonce, out.Withdraw, 32000000000)
	return dirErr, cliErr
}

func TestShareKeyReconstructionNamesNoOperator(t *testing.T) {
	for _, n := range []int{4, 7} {
		threshold := n - (n-1)/3
		out := sharePoPCeremonies(t, n, "hoodi", testAddress(0x73), 500, 2)
		ops := out.Committee.specOps
		for _, pos := range []struct {
			name string
			j    int
		}{{"base_key_first", 0}, {"base_key_last", threshold - 2}, {"first_key_outside_base", threshold - 1}, {"last_key", n - 1}} {
			t.Run(fmt.Sprintf("%d/%s", n, pos.name), func(t *testing.T) {
				// Valid control.
				dirErr, cliErr := verifyDir(t, out, nil)
				require.NoError(t, dirErr)
				require.NoError(t, cliErr)

				bad := flipShareKeySign(t, out, pos.j)
				v := bad.Validators[0]
				valPub := strings.TrimPrefix(v.Keyshares.Shares[0].Payload.PublicKey, "0x")

				// Single item.
				requireReconstructionNoOperator(t, crypto.ValidateKeysharesCLI(v.Keyshares, ops, out.Owner, v.Nonce, valPub))
				requireReconstructionNoOperator(t, crypto.ValidateSharePoPKeysharesCLI(v.Keyshares, ops, out.Owner, v.Nonce, valPub, out.Network))
				requireReconstructionNoOperator(t, validator.ValidateKeyshare(v.Keyshares, valPub, out.Owner.Hex(), v.Nonce))

				// Aggregate.
				deposits, ks, proofs := aggregate(bad)
				requireReconstructionNoOperator(t, validator.ValidateResults(deposits, ks, proofs, 2, out.Owner, out.Nonce, out.Withdraw))
				requireReconstructionNoOperator(t, validator.ValidateSharePoPResults(deposits, ks, proofs, 2, out.Owner, out.Nonce, out.Withdraw, out.Network))

				// Directory and command.
				dirErr, cliErr = verifyDir(t, bad, nil)
				requireReconstructionNoOperator(t, dirErr)
				require.Error(t, cliErr)
				require.Contains(t, cliErr.Error(), "failed to validate ceremony directory")
				require.Contains(t, cliErr.Error(), "reconstruction step")
				require.NotRegexp(t, `operator \d`, cliErr.Error())

				// Valid control after.
				dirErr, cliErr = verifyDir(t, out, nil)
				require.NoError(t, dirErr)
				require.NoError(t, cliErr)
			})
		}
	}
}

func TestDirectoryReadInNonceOrder(t *testing.T) {
	all := sharePoPCeremonies(t, 4, "hoodi", testAddress(0x71), 999998, 3)
	span := func(i int) *ceremonyOutput {
		cp := *all
		cp.Nonce = all.Validators[i].Nonce
		cp.Validators = all.Validators[i : i+2]
		return &cp
	}
	below, across := span(0), span(1) // 999998, 999999 and 999999, 1000000
	require.Equal(t, uint64(999999), across.Nonce)
	require.Equal(t, uint64(1000000), across.Validators[1].Nonce)

	// rename renames the validator directory of nonce from to carry the nonce text to.
	rename := func(from uint64, to string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			t.Helper()
			moved := 0
			prefix := fmt.Sprintf("%d-", from)
			for _, sub := range subDirs(t, dir) {
				if base := filepath.Base(sub); strings.HasPrefix(base, prefix) {
					require.NoError(t, os.Rename(sub, filepath.Join(dir, to+"-"+strings.TrimPrefix(base, prefix))))
					moved++
				}
			}
			require.Equal(t, 1, moved)
		}
	}
	reverseAggregate := func(t *testing.T, dir string) {
		t.Helper()
		for _, name := range []string{"deposit_data.json", "proofs.json"} {
			rewriteJSON(t, filepath.Join(dir, name), func(v any) {
				l := v.([]any)
				l[0], l[1] = l[1], l[0]
			})
		}
		rewriteJSON(t, filepath.Join(dir, "keyshares.json"), func(v any) {
			l := v.(map[string]any)["shares"].([]any)
			l[0], l[1] = l[1], l[0]
		})
	}

	// Two directories of one nonce: whichever of them is read first, the other fails the nonce check
	// or does not match the aggregated entry of its position.
	dup := []string{"unexpected nonce", "does not match aggregated"}

	for _, c := range []struct {
		name    string
		out     *ceremonyOutput
		edit    func(*testing.T, string)
		wantErr []string // nil: valid; otherwise the error contains one of these
	}{
		{name: "999998_to_999999", out: below},
		{name: "999999_to_1000000", out: across},
		{name: "999998_to_999999_aggregate_reversed", out: below, edit: reverseAggregate, wantErr: []string{"does not match aggregated"}},
		{name: "999999_to_1000000_aggregate_reversed", out: across, edit: reverseAggregate, wantErr: []string{"does not match aggregated"}},
		{name: "999999_to_1000000_duplicate_nonce", out: across, edit: rename(1000000, "999999"), wantErr: dup},
		{name: "999998_to_999999_duplicate_nonce", out: below, edit: rename(999999, "999998"), wantErr: dup},
		{name: "999999_to_1000000_gap", out: across, edit: rename(1000000, "1000001"), wantErr: []string{"unexpected nonce: 1000001"}},
		{name: "999999_to_1000000_zero_padded", out: across, edit: rename(999999, "0999999")},
		{name: "999999_to_1000000_unparsable_nonce", out: across, edit: rename(1000000, "18446744073709551616"), wantErr: []string{"parse nonce"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dirErr, cliErr := verifyDir(t, c.out, c.edit)
			if c.wantErr == nil {
				require.NoError(t, dirErr)
				require.NoError(t, cliErr)
				return
			}
			require.Error(t, dirErr)
			require.ErrorContains(t, cliErr, "failed to validate ceremony directory")
			for _, err := range []error{dirErr, cliErr} {
				found := false
				for _, s := range c.wantErr {
					found = found || strings.Contains(err.Error(), s)
				}
				require.True(t, found, "want one of %q, got %v", c.wantErr, err)
			}
		})
	}
}
