package flags

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"

	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
)

// SelectedNetwork is the network resolved from the network flag by the command's flag binding.
var SelectedNetwork crypto.Network

// networkUsage lists exactly the names the resolver accepts and those it refuses by name.
func networkUsage() string {
	return fmt.Sprintf("Network name. Supported: %s. Not supported by this version (use ssv-dkg v3.1.1): %s",
		strings.Join(crypto.SupportedNetworkNames(), ", "),
		strings.Join(crypto.UnsupportedNetworkNames(), ", "))
}

// bindNetwork reads the network option and resolves it through the network table.
func bindNetwork() error {
	Network = viper.GetString("network")
	n, err := crypto.ResolveNetwork(Network)
	if err != nil {
		return fmt.Errorf("😥 %w", err)
	}
	SelectedNetwork = n
	return nil
}
