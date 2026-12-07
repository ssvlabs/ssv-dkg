package crypto

import (
	"errors"
	"fmt"
	"math/rand"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
)

// A ceremony message names its deployment by three fields: the beacon fork version that signs the
// deposit data, the execution chain ID and the SSV contract. An operator accepts a message only when
// the three together are one enabled entry of the table.

// The literal values below are written independently of the table: the Hoodi genesis fork version,
// and the chain IDs and contracts of the Hoodi deployments and of mainnet.
var (
	msgHoodiFork        = [4]byte{0x10, 0x00, 0x09, 0x10}
	msgMainnetFork      = [4]byte{0x00, 0x00, 0x00, 0x00}
	msgPraterFork       = [4]byte{0x00, 0x00, 0x10, 0x20}
	msgHoleskyFork      = [4]byte{0x01, 0x01, 0x70, 0x00}
	msgSepoliaFork      = [4]byte{0x90, 0x00, 0x00, 0x69}
	msgHoodiChain       = uint64(560048)
	msgHoodiContract    = [20]byte(common.HexToAddress("0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"))
	msgStageContract    = [20]byte(common.HexToAddress("0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8"))
	msgMainnetContract  = [20]byte(common.HexToAddress("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1"))
	msgDevnetContract   = [20]byte(common.HexToAddress("0x6A8f9D8bC1D1c9c0aD4b5d1C4e6F2a3B9c8D7e6F"))
	msgNetworkTestsSeed = int64(65537)
)

type messageTriple struct {
	fork     [4]byte
	chainID  uint64
	contract [20]byte
}

func TestNetworkFromMessageEnabled(t *testing.T) {
	cases := []struct {
		name     string
		triple   messageTriple
		contract [20]byte
	}{
		{"hoodi", messageTriple{msgHoodiFork, msgHoodiChain, msgHoodiContract}, msgHoodiContract},
		{"hoodi-stage", messageTriple{msgHoodiFork, msgHoodiChain, msgStageContract}, msgStageContract},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, err := NetworkFromMessage(tc.triple.fork, tc.triple.chainID, tc.triple.contract)
			require.NoError(t, err)
			require.Equal(t, tc.name, n.Name)
			require.Equal(t, msgHoodiChain, n.ChainID)
			require.Equal(t, common.Address(tc.contract), n.ContractAddress)
			require.Equal(t, msgHoodiFork, n.ForkVersion())
			require.Equal(t, msgHoodiFork, [4]byte(n.Beacon.GenesisForkVersion()))
			require.True(t, n.Supported)

			// The entry resolved by name is the same entry.
			byName, err := ResolveNetwork(tc.name)
			require.NoError(t, err)
			require.Equal(t, byName, n)
		})
	}
}

// Every triple that is not exactly one enabled entry is refused, including each pair of fields taken
// from different entries and the mainnet entry that the table knows but does not enable.
func TestNetworkFromMessageRefused(t *testing.T) {
	cases := []struct {
		name   string
		triple messageTriple
	}{
		{"mainnet", messageTriple{msgMainnetFork, 1, msgMainnetContract}},
		{"zero", messageTriple{}},
		{"hoodi_fork_mainnet_chain", messageTriple{msgHoodiFork, 1, msgHoodiContract}},
		{"mainnet_fork_hoodi_chain", messageTriple{msgMainnetFork, msgHoodiChain, msgHoodiContract}},
		{"mainnet_fork_stage_contract", messageTriple{msgMainnetFork, msgHoodiChain, msgStageContract}},
		{"hoodi_fork_chain_mainnet_contract", messageTriple{msgHoodiFork, msgHoodiChain, msgMainnetContract}},
		{"mainnet_fork_chain_hoodi_contract", messageTriple{msgMainnetFork, 1, msgHoodiContract}},
		{"hoodi_fork_mainnet_chain_contract", messageTriple{msgHoodiFork, 1, msgMainnetContract}},
		{"hoodi_fork_chain_zero_contract", messageTriple{msgHoodiFork, msgHoodiChain, [20]byte{}}},
		{"hoodi_fork_contract_zero_chain", messageTriple{msgHoodiFork, 0, msgHoodiContract}},
		{"hoodi_chain_contract_zero_fork", messageTriple{[4]byte{}, msgHoodiChain, msgHoodiContract}},
		{"devnet", messageTriple{msgHoodiFork, 3151908, msgDevnetContract}},
		{"prater_fork", messageTriple{msgPraterFork, 5, msgHoodiContract}},
		{"holesky_fork", messageTriple{msgHoleskyFork, 17000, msgHoodiContract}},
		{"sepolia_fork", messageTriple{msgSepoliaFork, 11155111, msgHoodiContract}},
		{"holesky_fork_hoodi_chain", messageTriple{msgHoleskyFork, msgHoodiChain, msgHoodiContract}},
		{"hoodi_chain_plus_one", messageTriple{msgHoodiFork, msgHoodiChain + 1, msgHoodiContract}},
		{"max_chain", messageTriple{msgHoodiFork, ^uint64(0), msgStageContract}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// control before: the enabled entry is accepted
			_, err := NetworkFromMessage(msgHoodiFork, msgHoodiChain, msgHoodiContract)
			require.NoError(t, err)

			n, err := NetworkFromMessage(tc.triple.fork, tc.triple.chainID, tc.triple.contract)
			require.Error(t, err)
			require.True(t, errors.Is(err, ErrUnsupportedMessageNetwork), "got %v", err)
			require.Equal(t, Network{}, n)
			// the error names what the message carried, and the networks this version supports
			require.Contains(t, err.Error(), fmt.Sprintf("%d", tc.triple.chainID))
			require.Contains(t, err.Error(), "hoodi, hoodi-stage")

			// control after
			_, err = NetworkFromMessage(msgHoodiFork, msgHoodiChain, msgStageContract)
			require.NoError(t, err)
		})
	}
}

// Changing any single bit of any field of an enabled triple gives a refused triple, for every bit
// position. The order the bits are visited in is shuffled with a fixed seed.
func TestNetworkFromMessagePerturbedFields(t *testing.T) {
	rng := rand.New(rand.NewSource(msgNetworkTestsSeed)) //nolint:gosec // fixed seed for reproducible order
	enabled := []messageTriple{
		{msgHoodiFork, msgHoodiChain, msgHoodiContract},
		{msgHoodiFork, msgHoodiChain, msgStageContract},
	}
	const bits = 4*8 + 64 + 20*8
	checked := 0
	for _, base := range enabled {
		order := rng.Perm(bits)
		for _, bit := range order {
			p := base
			switch {
			case bit < 32:
				p.fork[bit/8] ^= 1 << (bit % 8)
			case bit < 96:
				p.chainID ^= 1 << (bit - 32)
			default:
				b := bit - 96
				p.contract[b/8] ^= 1 << (b % 8)
			}
			_, err := NetworkFromMessage(p.fork, p.chainID, p.contract)
			require.ErrorIs(t, err, ErrUnsupportedMessageNetwork, "bit %d of %+v", bit, base)
			checked++
		}
		_, err := NetworkFromMessage(base.fork, base.chainID, base.contract)
		require.NoError(t, err, "control after the perturbations")
	}
	require.Equal(t, 2*bits, checked)
}

// The message check accepts exactly the entries ResolveNetwork accepts by name, and nothing for the
// names it refuses.
func TestNetworkFromMessageMatchesTable(t *testing.T) {
	accepted := 0
	for _, n := range KnownNetworks() {
		got, err := NetworkFromMessage(n.ForkVersion(), n.ChainID, [20]byte(n.ContractAddress))
		if !n.Supported {
			require.ErrorIs(t, err, ErrUnsupportedMessageNetwork, n.Name)
			continue
		}
		require.NoError(t, err, n.Name)
		require.Equal(t, n, got)
		accepted++
	}
	require.Equal(t, len(SupportedNetworkNames()), accepted)
	require.Equal(t, 2, accepted)
}

// A returned entry is a copy: changing it does not change what the next check returns.
func TestNetworkFromMessageReturnsCopy(t *testing.T) {
	n, err := NetworkFromMessage(msgHoodiFork, msgHoodiChain, msgHoodiContract)
	require.NoError(t, err)
	n.ChainID = 1
	n.ContractAddress = common.Address(msgMainnetContract)
	again, err := NetworkFromMessage(msgHoodiFork, msgHoodiChain, msgHoodiContract)
	require.NoError(t, err)
	require.Equal(t, msgHoodiChain, again.ChainID)
	require.Equal(t, common.Address(msgHoodiContract), again.ContractAddress)
}

// The fork version of an entry that names no known beacon network is zero, so that such an entry
// is refused like any other unknown triple instead of ending the process.
func TestNetworkForkVersionOfUnknownBeacon(t *testing.T) {
	require.Equal(t, [4]byte{}, Network{}.ForkVersion())
	require.Equal(t, [4]byte{}, Network{Name: "devnet", ChainID: 3151908, Beacon: "devnet"}.ForkVersion())
	_, err := NetworkFromMessage(Network{}.ForkVersion(), 0, [20]byte{})
	require.ErrorIs(t, err, ErrUnsupportedMessageNetwork)
	hoodi, err := ResolveNetwork("hoodi")
	require.NoError(t, err)
	require.Equal(t, msgHoodiFork, hoodi.ForkVersion(), "control")
}
