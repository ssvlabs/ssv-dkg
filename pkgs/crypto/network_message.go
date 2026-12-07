package crypto

import (
	"errors"
	"fmt"
	"strings"

	e2m_core "github.com/ssvlabs/eth2-key-manager/core"
)

// ErrUnsupportedMessageNetwork is returned for a ceremony message whose fork version, chain ID and
// SSV contract are not together one enabled network.
var ErrUnsupportedMessageNetwork = errors.New("message names no network this version supports")

// ForkVersion returns the genesis fork version of the network's beacon network, or zero when the
// beacon network is empty or unknown.
func (n Network) ForkVersion() [4]byte {
	if _, err := e2m_core.NetworkFromString(string(n.Beacon)); err != nil {
		return [4]byte{}
	}
	return n.Beacon.GenesisForkVersion()
}

// NetworkFromMessage returns the enabled network whose fork version, chain ID and SSV contract are
// exactly the three fields a ceremony message carries. Any other combination, including fields of
// different networks and a known network that is not enabled, returns ErrUnsupportedMessageNetwork.
func NetworkFromMessage(fork [4]byte, chainID uint64, contract [20]byte) (Network, error) {
	for _, n := range networks {
		if n.Supported && n.ForkVersion() == fork && n.ChainID == chainID && [20]byte(n.ContractAddress) == contract {
			return n, nil
		}
	}
	return Network{}, fmt.Errorf("%w: fork version 0x%x, chain ID %d, contract 0x%x; supported networks: %s",
		ErrUnsupportedMessageNetwork, fork, chainID, contract, strings.Join(SupportedNetworkNames(), ", "))
}
