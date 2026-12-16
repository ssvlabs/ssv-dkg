package utils_test

// The result writer writes only v2.0.0 output. A legacy file, from a v3 release or from the legacy
// form of a new ceremony, and a batch that mixes legacy and v2.0.0 validators are refused before
// anything is created.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	cli_utils "github.com/ssvlabs/ssv-dkg/cli/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

func TestWriteResultsOnlyV200(t *testing.T) {
	write := func(t *testing.T, dds []*wire.DepositDataCLI, kss []*wire.KeySharesCLI, proofs [][]*wire.SignedProof, owner common.Address, nonce uint64, withdraw common.Address) (string, error) {
		dir := t.TempDir()
		return dir, cli_utils.WriteResults(zap.NewNop(), dds, kss, proofs, false, len(kss), owner, nonce, withdraw, dir)
	}
	requireEmpty := func(t *testing.T, dir string) {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Empty(t, entries, "nothing is written")
	}
	out := sharePoPCeremonies(t, 4, "hoodi", vcOwner, vcNonce+20, 1)
	v := out.Validators[0]
	t.Run("control_v2.0.0", func(t *testing.T) {
		dir, err := write(t, []*wire.DepositDataCLI{cloneJSON(t, v.Deposit)}, []*wire.KeySharesCLI{cloneJSON(t, v.Keyshares)},
			[][]*wire.SignedProof{cloneJSON(t, v.Proofs)}, out.Owner, v.Nonce, out.Withdraw)
		require.NoError(t, err)
		require.Len(t, subDirs(t, dir), 1)
	})
	t.Run("legacy_form_of_a_new_ceremony", func(t *testing.T) {
		dd, ks, proofs, err := legacyCeremony(t, 4, "hoodi", vcOwner, vcNonce+21)
		require.NoError(t, err)
		require.Equal(t, "v1.2.0", ks.Version)
		dir, err := write(t, []*wire.DepositDataCLI{dd}, []*wire.KeySharesCLI{ks}, [][]*wire.SignedProof{proofs}, vcOwner, vcNonce+21, out.Withdraw)
		require.ErrorContains(t, err, "v1.2.0")
		requireEmpty(t, dir)
	})
	t.Run("mixed_batch", func(t *testing.T) {
		dd, ks, proofs, err := legacyCeremony(t, 4, "hoodi", vcOwner, vcNonce+21)
		require.NoError(t, err)
		dir, err := write(t, []*wire.DepositDataCLI{cloneJSON(t, v.Deposit), dd}, []*wire.KeySharesCLI{cloneJSON(t, v.Keyshares), ks},
			[][]*wire.SignedProof{cloneJSON(t, v.Proofs), proofs}, out.Owner, v.Nonce, out.Withdraw)
		require.ErrorContains(t, err, "v1.2.0")
		requireEmpty(t, dir)
	})
	t.Run("released_v1.2.0", func(t *testing.T) {
		root := "../../integration_test/stubs/bulk/4"
		entries, err := os.ReadDir(root)
		require.NoError(t, err)
		src := subDirs(t, filepath.Join(root, entries[0].Name()))[0]
		ks := &wire.KeySharesCLI{}
		require.NoError(t, wire.LoadJSONFile(filepath.Join(src, "keyshares.json"), ks))
		require.Equal(t, "v1.2.0", ks.Version)
		var dds []*wire.DepositDataCLI
		require.NoError(t, wire.LoadJSONFile(filepath.Join(src, "deposit_data.json"), &dds))
		var proofs []*wire.SignedProof
		require.NoError(t, wire.LoadJSONFile(filepath.Join(src, "proofs.json"), &proofs))
		owner := common.HexToAddress(ks.Shares[0].ShareData.OwnerAddress)
		dir, err := write(t, dds, []*wire.KeySharesCLI{ks}, [][]*wire.SignedProof{proofs}, owner, ks.Shares[0].ShareData.OwnerNonce, common.HexToAddress("0x81592c3de184a3e2c0dcb5a261bc107bfa91f494"))
		require.ErrorContains(t, err, "v1.2.0")
		requireEmpty(t, dir)
	})
}
