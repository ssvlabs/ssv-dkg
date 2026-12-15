package utils_test

// Tests of the verify command and of the checks that the result writer runs before and after it
// writes a ceremony directory.
//
// The verify command reads a ceremony directory and accepts it only if every file checks out. It
// reads legacy directories (v1.1.0 and v1.2.0) as before and v2.0.0 directories with the share proof
// checks, taking the deployment from each item; a directory with shares data of neither layout, or
// of both, is refused. The command runs here through its cobra entry with the flags a user passes.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	cli_utils "github.com/ssvlabs/ssv-dkg/cli/utils"
	"github.com/ssvlabs/ssv-dkg/cli/verify"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

var vcOwner = testAddress(0x61)

const vcNonce = uint64(40)

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

func writeCeremony(t *testing.T, dir string, out *ceremonyOutput) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o750))
	agg := &wire.KeySharesCLI{Version: "v2.0.0", CreatedAt: out.Validators[0].Keyshares.CreatedAt}
	var deposits []*wire.DepositDataCLI
	var proofs [][]*wire.SignedProof
	for _, v := range out.Validators {
		sub := filepath.Join(dir, fmt.Sprintf("%06d-0x%s", v.Nonce, v.Deposit.PubKey))
		require.NoError(t, os.Mkdir(sub, 0o750))
		writeJSONFile(t, filepath.Join(sub, "deposit_data.json"), []*wire.DepositDataCLI{v.Deposit})
		writeJSONFile(t, filepath.Join(sub, "keyshares.json"), v.Keyshares)
		writeJSONFile(t, filepath.Join(sub, "proofs.json"), v.Proofs)
		agg.Shares = append(agg.Shares, v.Keyshares.Shares[0])
		deposits = append(deposits, v.Deposit)
		proofs = append(proofs, v.Proofs)
	}
	if len(out.Validators) > 1 {
		writeJSONFile(t, filepath.Join(dir, "deposit_data.json"), deposits)
		writeJSONFile(t, filepath.Join(dir, "keyshares.json"), agg)
		writeJSONFile(t, filepath.Join(dir, "proofs.json"), proofs)
	}
}

func rewriteJSON(t *testing.T, path string, f func(v any)) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test-only path from trusted caller
	require.NoError(t, err)
	var v any
	require.NoError(t, json.Unmarshal(b, &v))
	f(v)
	b, err = json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

func subDirs(t *testing.T, dir string) []string {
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

func firstItem(v any, part string) map[string]any {
	return v.(map[string]any)["shares"].([]any)[0].(map[string]any)[part].(map[string]any)
}

func copyDir(t *testing.T, src, dst string) {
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

// runVerify runs the verify command on dir, a directory under the current directory, with every flag
// given.
func runVerify(t *testing.T, dir string, validators int, owner common.Address, nonce uint64, withdraw common.Address, amount uint64) error {
	t.Helper()
	verify.Verify.SilenceUsage = true
	verify.Verify.SilenceErrors = true
	verify.Verify.SetArgs([]string{
		"--ceremonyDir", dir,
		"--validators", fmt.Sprintf("%d", validators),
		"--owner", owner.Hex(),
		"--nonce", fmt.Sprintf("%d", nonce),
		"--withdrawAddress", withdraw.Hex(),
		"--amount", fmt.Sprintf("%d", amount),
	})
	return verify.Verify.Execute()
}

type verifyCase struct {
	name       string
	prepare    func(t *testing.T, dir string) // writes the directory
	validators int
	owner      common.Address
	nonce      uint64
	withdraw   common.Address
	amount     uint64   // the deposit amount of the directory in Gwei; 0: 32 ETH
	wantErr    []string // nil: the directory is valid; otherwise text the error contains
}

func TestVerifyCommand(t *testing.T) {
	single := sharePoPCeremonies(t, 4, "hoodi", vcOwner, vcNonce, 1)
	bulk := sharePoPCeremonies(t, 7, "hoodi-stage", vcOwner, vcNonce, 3)
	big := sharePoPCeremonies(t, 13, "hoodi-stage", vcOwner, vcNonce, 1)
	legacyDD, legacyKS, legacyProofs, err := legacyCeremony(t, 7, "hoodi-stage", vcOwner, vcNonce+1)
	require.NoError(t, err)
	stage, err := crypto.ResolveNetwork("hoodi-stage")
	require.NoError(t, err)
	hoodi, err := crypto.ResolveNetwork("hoodi")
	require.NoError(t, err)

	fixtureOwner := common.HexToAddress("0x5cc0dde14e7256340cc820415a6022a7d1c93a35")
	fixtureWithdraw := common.HexToAddress("0x5cC0DdE14E7256340CC820415a6022a7d1c93A35")
	bulkWithdraw := common.HexToAddress("0x81592c3de184a3e2c0dcb5a261bc107bfa91f494")
	fromFixture := func(src string) func(*testing.T, string) {
		return func(t *testing.T, dir string) { copyDir(t, src, dir) }
	}
	ceremony := func(out *ceremonyOutput, edit func(t *testing.T, dir string)) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			writeCeremony(t, dir, out)
			if edit != nil {
				edit(t, dir)
			}
		}
	}

	cases := []verifyCase{
		{name: "v1.1.0/valid-1", prepare: fromFixture("../../pkgs/validator/testdata/results--valid-1"), validators: 1, owner: fixtureOwner, nonce: 2731, withdraw: fixtureWithdraw},
		{name: "v1.1.0/valid-3", prepare: fromFixture("../../pkgs/validator/testdata/results--valid-3"), validators: 3, owner: fixtureOwner, nonce: 2731, withdraw: fixtureWithdraw},
		{name: "v1.1.0/incorrect-pubkey", prepare: fromFixture("../../pkgs/validator/testdata/results--incorrect-pubkey"), validators: 1, owner: fixtureOwner, nonce: 2731, withdraw: fixtureWithdraw,
			wantErr: []string{"validator public key does not match deposit-data public key"}},
		{name: "v1.1.0/invalid-deposit-data-signature", prepare: fromFixture("../../pkgs/validator/testdata/results--invalid-deposit-data-signature"), validators: 1, owner: fixtureOwner, nonce: 2731, withdraw: fixtureWithdraw,
			wantErr: []string{"invalid signature"}},
		{name: "v1.1.0/missing-aggregations", prepare: fromFixture("../../pkgs/validator/testdata/results--missing-aggregations"), validators: 3, owner: fixtureOwner, nonce: 2731, withdraw: fixtureWithdraw,
			wantErr: []string{"keyshares.json"}},
		{name: "v1.1.0/wrong_nonce", prepare: fromFixture("../../pkgs/validator/testdata/results--valid-1"), validators: 1, owner: fixtureOwner, nonce: 2732, withdraw: fixtureWithdraw,
			wantErr: []string{"nonce"}},
		{name: "v1.1.0/claims_domain", prepare: func(t *testing.T, dir string) {
			copyDir(t, "../../pkgs/validator/testdata/results--valid-1", dir)
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) {
				firstItem(v, "data")["chainId"] = hoodi.ChainID
				firstItem(v, "data")["contractAddress"] = hoodi.ContractAddress.Hex()
			})
		}, validators: 1, owner: fixtureOwner, nonce: 2731, withdraw: fixtureWithdraw, wantErr: []string{"v1.1.0"}},

		{name: "v2.0.0/single", prepare: ceremony(single, nil), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw},
		{name: "v2.0.0/bulk", prepare: ceremony(bulk, nil), validators: 3, owner: vcOwner, nonce: vcNonce, withdraw: bulk.Withdraw},
		{name: "v2.0.0/13_operators", prepare: ceremony(big, nil), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: big.Withdraw},
		{name: "v2.0.0/other_deployment", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { firstItem(v, "data")["contractAddress"] = stage.ContractAddress.Hex() })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw,
			wantErr: []string{"share proof step", fmt.Sprintf("operator %d", single.Committee.ids[0])}},
		{name: "v2.0.0/contradictory_domain", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { firstItem(v, "data")["chainId"] = 1 })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"chain ID 1"}},
		{name: "v2.0.0/chainId_absent", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { delete(firstItem(v, "data"), "chainId") })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"chainId"}},
		{name: "v2.0.0/contractAddress_null", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { firstItem(v, "data")["contractAddress"] = nil })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"contractAddress"}},
		{name: "v2.0.0/version_unknown", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { v.(map[string]any)["version"] = "v2.0.1" })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{`"v2.0.1"`}},
		{name: "v2.0.0/version_v1.2.0", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { v.(map[string]any)["version"] = wire.KeysharesVersionV120 })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"v1.2.0"}},
		{name: "v2.0.0/empty_layout", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) { firstItem(v, "payload")["sharesData"] = "0x" })
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"length step"}},
		{name: "v2.0.0/legacy_layout", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) {
				p := firstItem(v, "payload")
				p["sharesData"] = p["sharesData"].(string)[:2+2*(96+304*4)]
			})
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"length step"}},
		{name: "v2.0.0/signature_of_other_ceremony", prepare: ceremony(single, func(t *testing.T, dir string) {
			rewriteJSON(t, filepath.Join(subDirs(t, dir)[0], "keyshares.json"), func(v any) {
				p := firstItem(v, "payload")
				s := p["sharesData"].(string)
				p["sharesData"] = "0x" + hex.EncodeToString(big.Validators[0].SharesData[:96]) + s[2+192:]
			})
		}), validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"registration signature step"}},
		{name: "v2.0.0/mixed_layouts", prepare: ceremony(bulk, func(t *testing.T, dir string) {
			sub := subDirs(t, dir)[1]
			require.NoError(t, os.RemoveAll(sub))
			sub = filepath.Join(dir, fmt.Sprintf("%06d-0x%s", vcNonce+1, legacyDD.PubKey))
			require.NoError(t, os.Mkdir(sub, 0o750))
			writeJSONFile(t, filepath.Join(sub, "deposit_data.json"), []*wire.DepositDataCLI{legacyDD})
			writeJSONFile(t, filepath.Join(sub, "keyshares.json"), legacyKS)
			writeJSONFile(t, filepath.Join(sub, "proofs.json"), legacyProofs)
		}), validators: 3, owner: vcOwner, nonce: vcNonce, withdraw: bulk.Withdraw, wantErr: []string{"version"}},
		{name: "v2.0.0/wrong_owner", prepare: ceremony(single, nil), validators: 1, owner: testAddress(0x62), nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"owner"}},
		{name: "v2.0.0/wrong_nonce", prepare: ceremony(single, nil), validators: 1, owner: vcOwner, nonce: vcNonce + 1, withdraw: single.Withdraw, wantErr: []string{"nonce"}},
		{name: "v2.0.0/wrong_validator_count", prepare: ceremony(bulk, nil), validators: 2, owner: vcOwner, nonce: vcNonce, withdraw: bulk.Withdraw, wantErr: []string{"validators"}},
		{name: "empty_directory", prepare: func(t *testing.T, dir string) { require.NoError(t, os.MkdirAll(dir, 0o750)) },
			validators: 1, owner: vcOwner, nonce: vcNonce, withdraw: single.Withdraw, wantErr: []string{"no validator directories found"}},
	}
	// Released v1.2.0 ceremonies: the single and ten validator ceremony of each committee size.
	for _, n := range []string{"4", "7", "10", "13"} {
		root := filepath.Join("../../integration_test/stubs/bulk", n)
		entries, err := os.ReadDir(root)
		require.NoError(t, err)
		require.Len(t, entries, 3)
		for i, count := range []int{1, 10} {
			src := filepath.Join(root, entries[i].Name())
			ks := &wire.KeySharesCLI{}
			require.NoError(t, wire.LoadJSONFile(filepath.Join(subDirs(t, src)[0], "keyshares.json"), ks))
			require.Equal(t, "v1.2.0", ks.Version)
			owner := common.HexToAddress(ks.Shares[0].ShareData.OwnerAddress)
			var deposits []*wire.DepositDataCLI
			require.NoError(t, wire.LoadJSONFile(filepath.Join(subDirs(t, src)[0], "deposit_data.json"), &deposits))
			require.Len(t, deposits, 1)
			cases = append(cases, verifyCase{name: fmt.Sprintf("v1.2.0/%s_operators/%d_validators", n, count), prepare: fromFixture(src),
				validators: count, owner: owner, nonce: 1, withdraw: bulkWithdraw, amount: deposits[0].Amount})
		}
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			work := t.TempDir()
			c.prepare(t, filepath.Join(work, "ceremony"))
			t.Chdir(work)
			amount := c.amount
			if amount == 0 {
				amount = 32000000000
			}
			err := runVerify(t, "ceremony", c.validators, c.owner, c.nonce, c.withdraw, amount)
			if c.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), "failed to validate ceremony directory")
			for _, s := range c.wantErr {
				require.Contains(t, err.Error(), s)
			}
		})
	}
}

// The result writer checks its input before it creates anything, and the directory it wrote after.
func TestWriteResultsSharePoP(t *testing.T) {
	out := sharePoPCeremonies(t, 4, "hoodi", vcOwner, vcNonce+10, 1)
	v := out.Validators[0]
	write := func(t *testing.T, ks *wire.KeySharesCLI, dir string) error {
		return cli_utils.WriteResults(zap.NewNop(), []*wire.DepositDataCLI{cloneJSON(t, v.Deposit)}, []*wire.KeySharesCLI{ks},
			[][]*wire.SignedProof{cloneJSON(t, v.Proofs)}, false, 1, out.Owner, v.Nonce, out.Withdraw, dir)
	}
	t.Run("valid", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, write(t, cloneJSON(t, v.Keyshares), dir))
		ceremonies := subDirs(t, dir)
		require.Len(t, ceremonies, 1)
		require.NoError(t, validator.ValidateResultsDir(ceremonies[0], 1, out.Owner, v.Nonce, out.Withdraw))
		b, err := os.ReadFile(filepath.Join(subDirs(t, ceremonies[0])[0], "keyshares.json"))
		require.NoError(t, err)
		require.Contains(t, string(b), `"version":"v2.0.0"`)
		require.Contains(t, string(b), `"chainId":560048,"contractAddress":"0x80b1D93D1b27d0C2f6Bf11F8A29337537De575d2"`)
		require.Contains(t, string(b), v.Keyshares.Shares[0].Payload.SharesData)
	})
	refused := map[string]func(ks *wire.KeySharesCLI){
		"proofs_swapped": func(ks *wire.KeySharesCLI) {
			b, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].Payload.SharesData, "0x"))
			require.NoError(t, err)
			p0, p1 := 96+304*4, 96+304*4+96
			x := append([]byte(nil), b[p0:p0+96]...)
			copy(b[p0:p0+96], b[p1:p1+96])
			copy(b[p1:p1+96], x)
			ks.Shares[0].Payload.SharesData = "0x" + hex.EncodeToString(b)
		},
		"chainId_absent": func(ks *wire.KeySharesCLI) { ks.Shares[0].ShareData.ChainID = nil },
		"version_v1.2.0": func(ks *wire.KeySharesCLI) { ks.Version = wire.KeysharesVersionV120 },
		"appended_signature": func(ks *wire.KeySharesCLI) {
			ks.Shares[0].Payload.SharesData += ks.Shares[0].Payload.SharesData[2 : 2+192]
		},
		"contract_of_mainnet": func(ks *wire.KeySharesCLI) {
			a := common.HexToAddress("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1")
			ks.Shares[0].ShareData.ContractAddress = &a
		},
	}
	for _, name := range []string{"proofs_swapped", "chainId_absent", "version_v1.2.0", "appended_signature", "contract_of_mainnet"} {
		t.Run("refused/"+name, func(t *testing.T) {
			dir := t.TempDir()
			ks := cloneJSON(t, v.Keyshares)
			refused[name](ks)
			require.Error(t, write(t, ks, dir))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, entries, "nothing is written for a refused validator")
		})
	}
}

// runVerifyLogged runs the verify command like runVerify, with --amount only when amount is given,
// and returns what the command logged.
func runVerifyLogged(t *testing.T, dir string, validators int, owner common.Address, nonce uint64, withdraw common.Address, amount *uint64) (string, error) {
	t.Helper()
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	verify.Verify.SilenceUsage = true
	verify.Verify.SilenceErrors = true
	args := []string{
		"--ceremonyDir", dir,
		"--validators", fmt.Sprintf("%d", validators),
		"--owner", owner.Hex(),
		"--nonce", fmt.Sprintf("%d", nonce),
		"--withdrawAddress", withdraw.Hex(),
	}
	// The command is one value for the whole test binary, so the flag forgets an earlier run.
	verify.Verify.PersistentFlags().Lookup("amount").Changed = false
	if amount != nil {
		args = append(args, "--amount", fmt.Sprintf("%d", *amount))
	}
	verify.Verify.SetArgs(args)
	err := verify.Verify.Execute()
	return logged.String(), err
}

// The verify command says which deployment a valid v2.0.0 directory is for and warns for a legacy
// directory, which names none. It checks the deposit amount when --amount is given, and the two
// deposit roots always.
func TestVerifyCommandReport(t *testing.T) {
	single := sharePoPCeremonies(t, 4, "hoodi", vcOwner, vcNonce, 1)
	bulk := sharePoPCeremonies(t, 7, "hoodi-stage", vcOwner, vcNonce, 3)
	hoodi, err := crypto.ResolveNetwork("hoodi")
	require.NoError(t, err)
	stage, err := crypto.ResolveNetwork("hoodi-stage")
	require.NoError(t, err)
	fixtureOwner := common.HexToAddress("0x5cc0dde14e7256340cc820415a6022a7d1c93a35")
	fixtureWithdraw := common.HexToAddress("0x5cC0DdE14E7256340CC820415a6022a7d1c93A35")
	amount := func(v uint64) *uint64 { return &v }
	const valid = "Ceremony is valid."

	t.Run("deployment", func(t *testing.T) {
		for _, c := range []struct {
			name       string
			out        *ceremonyOutput
			validators int
			network    crypto.Network
		}{
			{name: "hoodi", out: single, validators: 1, network: hoodi},
			{name: "hoodi-stage_bulk", out: bulk, validators: 3, network: stage},
		} {
			t.Run(c.name, func(t *testing.T) {
				t.Chdir(t.TempDir())
				writeCeremony(t, "ceremony", c.out)
				logged, err := runVerifyLogged(t, "ceremony", c.validators, vcOwner, vcNonce, c.out.Withdraw, nil)
				require.NoError(t, err)
				require.Contains(t, logged, valid)
				require.Contains(t, logged, fmt.Sprintf("Keyshares version v2.0.0 for network %s: chain ID %d, SSV contract %s.",
					c.network.Name, c.network.ChainID, c.network.ContractAddress.Hex()))
				require.NotContains(t, logged, "Warning")
			})
		}
		require.NotEqual(t, hoodi.ContractAddress, stage.ContractAddress)
	})

	t.Run("legacy_warning", func(t *testing.T) {
		for _, c := range []struct {
			name       string
			validators int
		}{{name: "results--valid-1", validators: 1}, {name: "results--valid-3", validators: 3}} {
			t.Run(c.name, func(t *testing.T) {
				src, err := filepath.Abs(filepath.Join("../../pkgs/validator/testdata", c.name))
				require.NoError(t, err)
				t.Chdir(t.TempDir())
				copyDir(t, src, "ceremony")
				logged, err := runVerifyLogged(t, "ceremony", c.validators, fixtureOwner, 2731, fixtureWithdraw, nil)
				require.NoError(t, err)
				require.Contains(t, logged, valid)
				require.Contains(t, logged, "Warning: keyshares version v1.1.0 has the layout from before the SSV Glamsterdam fork and names no network.")
				require.NotContains(t, logged, "for network")
			})
		}
	})

	t.Run("amount", func(t *testing.T) {
		t.Chdir(t.TempDir())
		writeCeremony(t, "ceremony", bulk)
		run := func(a *uint64) (string, error) {
			return runVerifyLogged(t, "ceremony", 3, vcOwner, vcNonce, bulk.Withdraw, a)
		}
		logged, err := run(amount(32000000000))
		require.NoError(t, err)
		require.Contains(t, logged, valid)
		logged, err = run(amount(64000000000))
		require.ErrorContains(t, err, "deposit data of validator 0 has amount 32000000000, expected 64000000000")
		require.NotContains(t, logged, valid)
		// without the option the amount is not checked, as before
		logged, err = run(nil)
		require.NoError(t, err)
		require.Contains(t, logged, valid)
	})

	t.Run("deposit_roots", func(t *testing.T) {
		for _, c := range []struct{ field, wantErr string }{
			{field: "deposit_message_root", wantErr: "deposit message root"},
			{field: "deposit_data_root", wantErr: "deposit data root"},
		} {
			t.Run(c.field, func(t *testing.T) {
				t.Chdir(t.TempDir())
				writeCeremony(t, "ceremony", single)
				path := filepath.Join(subDirs(t, "ceremony")[0], "deposit_data.json")
				logged, err := runVerifyLogged(t, "ceremony", 1, vcOwner, vcNonce, single.Withdraw, nil)
				require.NoError(t, err, "control")
				require.Contains(t, logged, valid)
				rewriteJSON(t, path, func(v any) {
					item := v.([]any)[0].(map[string]any)
					require.Len(t, item[c.field], 64)
					item[c.field] = strings.Repeat("ab", 32)
				})
				logged, err = runVerifyLogged(t, "ceremony", 1, vcOwner, vcNonce, single.Withdraw, nil)
				require.ErrorContains(t, err, c.wantErr)
				require.NotContains(t, logged, valid)
			})
		}
	})
}
