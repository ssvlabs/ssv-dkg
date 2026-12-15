package crypto

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	e2m_core "github.com/ssvlabs/eth2-key-manager/core"
)

// Network is one SSV network deployment: the name a user selects it by, the execution chain ID, the
// SSV contract that registrations are sent to, and the beacon network whose genesis fork version
// signs deposit data. Two deployments can share a chain and a beacon network and differ only in
// their contract, so the name, not the fork version, identifies a deployment.
type Network struct {
	Name            string
	ChainID         uint64
	ContractAddress common.Address
	Beacon          e2m_core.Network
	// Supported is false for a network this version knows but does not produce keyshares for.
	Supported bool
}

var (
	// ErrUnsupportedNetwork is returned for a network this version refuses by name.
	ErrUnsupportedNetwork = errors.New("network not supported by this version")
	// ErrUnknownNetwork is returned for a name that matches no network.
	ErrUnknownNetwork = errors.New("unknown network")
)

// legacyVersion is the release that still produces keyshares for networks this version refuses.
const legacyVersion = "v3.1.1"

// networks is the one table of deployments. This version produces keyshares in the SSV Glamsterdam
// fork format, so only the Hoodi deployments are enabled; mainnet stays known so that it is refused
// by name.
var networks = []Network{
	{
		Name:            "hoodi",
		ChainID:         560048,
		ContractAddress: common.HexToAddress("0x80b1D93D1b27d0C2f6Bf11F8A29337537De575d2"),
		Beacon:          e2m_core.HoodiNetwork,
		Supported:       true,
	},
	{
		Name:            "hoodi-stage",
		ChainID:         560048,
		ContractAddress: common.HexToAddress("0xA1563c18f5d95E82c5BA0512416722EA8243Ae27"),
		Beacon:          e2m_core.HoodiNetwork,
		Supported:       true,
	},
	{
		Name:            "mainnet",
		ChainID:         1,
		ContractAddress: common.HexToAddress("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1"),
		Beacon:          e2m_core.MainNetwork,
		Supported:       false,
	},
}

// refusedWithoutEntry are networks earlier versions accepted that have no deployment entry here.
// They are refused by name with the same guidance as mainnet.
var refusedWithoutEntry = []string{"prater", "sepolia", "holesky"}

type networkError struct {
	name string
	kind error
}

func (e *networkError) Error() string {
	// The name is quoted as given, so that an empty or padded name is visible in the message.
	supported := strings.Join(SupportedNetworkNames(), ", ")
	if errors.Is(e.kind, ErrUnsupportedNetwork) {
		return fmt.Sprintf(`network "%s" is not supported by this version of ssv-dkg, which produces keyshares for the SSV Glamsterdam fork; supported networks: %s; use ssv-dkg %s for %s`,
			e.name, supported, legacyVersion, e.name)
	}
	return fmt.Sprintf(`unknown network "%s"; supported networks: %s`, e.name, supported)
}

func (e *networkError) Is(target error) bool { return target == e.kind }

// ResolveNetwork returns the enabled network with exactly this name. A known network that this
// version does not support returns ErrUnsupportedNetwork, any other name ErrUnknownNetwork.
func ResolveNetwork(name string) (Network, error) {
	for _, n := range networks {
		if n.Name != name {
			continue
		}
		if !n.Supported {
			return Network{}, &networkError{name: name, kind: ErrUnsupportedNetwork}
		}
		return n, nil
	}
	for _, n := range refusedWithoutEntry {
		if n == name {
			return Network{}, &networkError{name: name, kind: ErrUnsupportedNetwork}
		}
	}
	return Network{}, &networkError{name: name, kind: ErrUnknownNetwork}
}

// KnownNetworks returns a copy of the deployment table, including entries that are not supported.
func KnownNetworks() []Network {
	return append([]Network(nil), networks...)
}

// SupportedNetworkNames returns the names ResolveNetwork accepts, in table order.
func SupportedNetworkNames() []string {
	var names []string
	for _, n := range networks {
		if n.Supported {
			names = append(names, n.Name)
		}
	}
	return names
}

// UnsupportedNetworkNames returns the names ResolveNetwork refuses with guidance to use v3.1.1.
func UnsupportedNetworkNames() []string {
	var names []string
	for _, n := range networks {
		if !n.Supported {
			names = append(names, n.Name)
		}
	}
	return append(names, refusedWithoutEntry...)
}
