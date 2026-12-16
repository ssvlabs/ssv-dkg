package verify

import (
	"fmt"
	"log"
	"os"

	"github.com/aquasecurity/table"
	"github.com/spf13/cobra"

	"github.com/ssvlabs/ssv-dkg/cli/flags"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
)

func init() {
	flags.SetVerifyFlags(Verify)
}

var Verify = &cobra.Command{
	Use:   "verify",
	Short: "Verifies a DKG ceremony directory",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := flags.BindVerifyFlags(cmd); err != nil {
			return err
		}

		err := validator.ValidateResultsDir(
			flags.CeremonyDir,
			int(flags.Validators),
			flags.OwnerAddress,
			flags.Nonce,
			flags.WithdrawAddress,
		)
		if err != nil {
			return fmt.Errorf("failed to validate ceremony directory: %w", err)
		}
		summary, err := validator.SummarizeResultsDir(flags.CeremonyDir)
		if err != nil {
			return fmt.Errorf("failed to validate ceremony directory: %w", err)
		}
		// The amount is checked only when it is given, so a directory with another amount still
		// verifies without the option, as before.
		if cmd.PersistentFlags().Changed("amount") {
			for i, amount := range summary.Amounts {
				if amount != flags.Amount {
					return fmt.Errorf("failed to validate ceremony directory: deposit data of validator %d has amount %d, expected %d", i, amount, flags.Amount)
				}
			}
		}

		log.Printf("Ceremony is valid.")
		if summary.Network != nil {
			log.Printf("Keyshares version %s for network %s: chain ID %d, SSV contract %s.",
				summary.KeysharesVersion, summary.Network.Name, summary.Network.ChainID, summary.Network.ContractAddress.Hex())
		} else {
			log.Printf("Warning: keyshares version %s has the layout from before the SSV Glamsterdam fork and names no network. "+
				"SSV nodes reject its registration once the fork is active; to register the validator after the fork, run a resign ceremony with this version.",
				summary.KeysharesVersion)
		}

		tbl := table.New(os.Stdout)
		tbl.SetHeaders("Directory", "Withdrawal Address", "Nonce", "Owner Address", "Validators")
		tbl.AddRow(
			flags.CeremonyDir,
			flags.WithdrawAddress.String(),
			fmt.Sprintf("%d", flags.Nonce),
			flags.OwnerAddress.String(),
			fmt.Sprintf("%d", flags.Validators),
		)
		tbl.Render()

		return nil
	},
}
