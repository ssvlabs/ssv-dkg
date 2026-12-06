package crypto

import (
	"errors"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/stretchr/testify/require"

	e2m_core "github.com/ssvlabs/eth2-key-manager/core"
)

// The expected values below are copied from the SSV node's network configuration (name, chain ID
// and registry contract of each network) and from the beacon chain genesis fork versions. They are
// written out here, not derived from the table under test.
type wantNetwork struct {
	name      string
	chainID   uint64
	contract  string // EIP-55 form, exactly as the node configuration writes it
	beacon    e2m_core.Network
	fork      phase0.Version
	supported bool
}

var (
	hoodiGenesisFork   = phase0.Version{0x10, 0x00, 0x09, 0x10}
	mainnetGenesisFork = phase0.Version{0x00, 0x00, 0x00, 0x00}

	wantHoodi = wantNetwork{
		name:      "hoodi",
		chainID:   560048,
		contract:  "0x58410Bef803ECd7E63B23664C586A6DB72DAf59c",
		beacon:    "hoodi",
		fork:      hoodiGenesisFork,
		supported: true,
	}
	wantHoodiStage = wantNetwork{
		name:      "hoodi-stage",
		chainID:   560048,
		contract:  "0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8",
		beacon:    "hoodi", // the stage deployment runs on the Hoodi beacon chain
		fork:      hoodiGenesisFork,
		supported: true,
	}
	wantMainnet = wantNetwork{
		name:      "mainnet",
		chainID:   1,
		contract:  "0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1",
		beacon:    "mainnet",
		fork:      mainnetGenesisFork,
		supported: false,
	}
	wantSupportedNames   = []string{"hoodi", "hoodi-stage"}
	wantUnsupportedNames = []string{"mainnet", "prater", "sepolia", "holesky"}
)

func unsupportedMessage(name string) string {
	return `network "` + name + `" is not supported by this version of ssv-dkg, which produces keyshares for the SSV Glamsterdam fork; supported networks: hoodi, hoodi-stage; use ssv-dkg v3.1.1 for ` + name
}

func unknownMessage(name string) string {
	return `unknown network "` + name + `"; supported networks: hoodi, hoodi-stage`
}

func requireNetwork(t *testing.T, want wantNetwork, got Network) {
	t.Helper()
	require.Equal(t, want.name, got.Name)
	require.Equal(t, want.chainID, got.ChainID)
	require.Equal(t, want.contract, got.ContractAddress.Hex())
	require.Equal(t, want.beacon, got.Beacon)
	require.Equal(t, want.fork, got.Beacon.GenesisForkVersion())
	require.Equal(t, want.supported, got.Supported)
}

func knownByName(t *testing.T) map[string]Network {
	t.Helper()
	m := map[string]Network{}
	for _, n := range KnownNetworks() {
		_, dup := m[n.Name]
		require.False(t, dup, "duplicate table entry %q", n.Name)
		m[n.Name] = n
	}
	return m
}

// Every entry of the release table matches the node's configuration for that network.
func TestNetworkTable(t *testing.T) {
	known := knownByName(t)
	for _, want := range []wantNetwork{wantHoodi, wantHoodiStage, wantMainnet} {
		t.Run(want.name, func(t *testing.T) {
			got, ok := known[want.name]
			require.True(t, ok, "missing table entry %q", want.name)
			requireNetwork(t, want, got)
		})
	}
}

// The table holds exactly the two enabled deployments and mainnet, and no two entries share a
// contract: the two Hoodi deployments share a chain and a fork version and differ only there.
func TestNetworkTableEntries(t *testing.T) {
	known := knownByName(t)
	names := make([]string, 0, len(known))
	for name := range known {
		names = append(names, name)
	}
	sort.Strings(names)
	require.Equal(t, []string{"hoodi", "hoodi-stage", "mainnet"}, names)

	contracts := map[string]string{}
	for name, n := range known {
		c := strings.ToLower(n.ContractAddress.Hex())
		other, dup := contracts[c]
		require.False(t, dup, "%s and %s share contract %s", name, other, c)
		contracts[c] = name
	}
	require.Equal(t, known["hoodi"].ChainID, known["hoodi-stage"].ChainID)
	require.Equal(t, known["hoodi"].Beacon, known["hoodi-stage"].Beacon)
	require.NotEqual(t, known["hoodi"].ContractAddress, known["hoodi-stage"].ContractAddress)
}

func TestResolveNetworkEnabled(t *testing.T) {
	for _, want := range []wantNetwork{wantHoodi, wantHoodiStage} {
		t.Run(want.name, func(t *testing.T) {
			got, err := ResolveNetwork(want.name)
			require.NoError(t, err)
			requireNetwork(t, want, got)
		})
	}
}

// Networks this version does not produce keyshares for are refused by name, with guidance to use
// v3.1.1, and never resolve to a usable network.
func TestResolveNetworkRefused(t *testing.T) {
	for _, name := range wantUnsupportedNames {
		t.Run(name, func(t *testing.T) {
			got, err := ResolveNetwork(name)
			require.Error(t, err)
			require.True(t, errors.Is(err, ErrUnsupportedNetwork), "error %v is not ErrUnsupportedNetwork", err)
			require.False(t, errors.Is(err, ErrUnknownNetwork))
			require.Equal(t, unsupportedMessage(name), err.Error())
			require.Equal(t, Network{}, got)
		})
	}
}

func TestResolveNetworkUnknown(t *testing.T) {
	cases := []struct {
		label string
		name  string
	}{
		{"empty", ""},
		{"devnet", "devnet"},
		{"local-testnet", "local-testnet"},
		{"holesky-stage", "holesky-stage"},
		{"uppercase", "HOODI"},
		{"capitalized_mainnet", "Mainnet"},
		{"leading_space", " hoodi"},
		{"trailing_space", "hoodi "},
		{"trailing_newline", "hoodi\n"},
		{"underscore", "hoodi_stage"},
		{"chain_id", "560048"},
		{"contract_address", "0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8"},
	}
	for _, c := range cases {
		t.Run(c.label, func(t *testing.T) {
			got, err := ResolveNetwork(c.name)
			require.Error(t, err)
			require.True(t, errors.Is(err, ErrUnknownNetwork), "error %v is not ErrUnknownNetwork", err)
			require.False(t, errors.Is(err, ErrUnsupportedNetwork))
			require.Equal(t, unknownMessage(c.name), err.Error())
			require.Equal(t, Network{}, got)
		})
	}
}

// Seeded perturbations of every known name (a changed case, an inserted, removed or doubled
// character) are refused as unknown: a near miss never selects a network.
func TestResolveNetworkPerturbedNames(t *testing.T) {
	rng := rand.New(rand.NewSource(65537)) //nolint:gosec // deterministic test perturbations
	valid := map[string]bool{}
	for _, n := range append(append([]string{}, wantSupportedNames...), wantUnsupportedNames...) {
		valid[n] = true
	}
	const extra = " _-.0A\t\n"
	checked := 0
	for name := range valid {
		for i := 0; i < 50; i++ {
			b := []byte(name)
			pos := rng.Intn(len(b))
			switch rng.Intn(4) {
			case 0:
				b[pos] = byte(strings.ToUpper(string(b[pos]))[0])
			case 1:
				c := extra[rng.Intn(len(extra))]
				b = append(b[:pos], append([]byte{c}, b[pos:]...)...)
			case 2:
				b = append(b[:pos], b[pos+1:]...)
			case 3:
				b = append(b[:pos], append([]byte{b[pos]}, b[pos:]...)...)
			}
			p := string(b)
			if valid[p] {
				continue
			}
			_, err := ResolveNetwork(p)
			require.Error(t, err, "perturbed name %q resolved", p)
			require.True(t, errors.Is(err, ErrUnknownNetwork), "perturbed name %q: %v", p, err)
			require.Equal(t, unknownMessage(p), err.Error())
			checked++
		}
	}
	require.Greater(t, checked, 250)
}

// Resolution has no state: the same names in a seeded random order, twice, give the same results.
func TestResolveNetworkOrderIndependent(t *testing.T) {
	names := []string{"hoodi", "hoodi-stage", "mainnet", "prater", "sepolia", "holesky", "devnet", ""}
	type outcome struct {
		n   Network
		err string
	}
	first := map[string]outcome{}
	for _, name := range names {
		n, err := ResolveNetwork(name)
		o := outcome{n: n}
		if err != nil {
			o.err = err.Error()
		}
		first[name] = o
	}
	rng := rand.New(rand.NewSource(65537)) //nolint:gosec // deterministic test order
	for round := 0; round < 2; round++ {
		order := append([]string{}, names...)
		rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		for _, name := range order {
			n, err := ResolveNetwork(name)
			o := outcome{n: n}
			if err != nil {
				o.err = err.Error()
			}
			require.Equal(t, first[name], o, "name %q", name)
		}
	}
}

// Changing what KnownNetworks returns does not change the table.
func TestKnownNetworksIsACopy(t *testing.T) {
	list := KnownNetworks()
	for i := range list {
		list[i].ChainID = 3151908
		list[i].ContractAddress[0] ^= 0xff
		list[i].Supported = true
		list[i].Name = "changed"
	}
	got, err := ResolveNetwork("hoodi-stage")
	require.NoError(t, err)
	requireNetwork(t, wantHoodiStage, got)
	_, err = ResolveNetwork("mainnet")
	require.True(t, errors.Is(err, ErrUnsupportedNetwork))
	known := knownByName(t)
	requireNetwork(t, wantMainnet, known["mainnet"])
}

func TestNetworkNameLists(t *testing.T) {
	require.Equal(t, wantSupportedNames, SupportedNetworkNames())
	require.Equal(t, wantUnsupportedNames, UnsupportedNetworkNames())
	for _, name := range SupportedNetworkNames() {
		_, err := ResolveNetwork(name)
		require.NoError(t, err, name)
	}
	for _, name := range UnsupportedNetworkNames() {
		_, err := ResolveNetwork(name)
		require.True(t, errors.Is(err, ErrUnsupportedNetwork), name)
	}
	// Changing a returned list does not change the next one.
	SupportedNetworkNames()[0] = "mainnet"
	UnsupportedNetworkNames()[0] = "hoodi"
	require.Equal(t, wantSupportedNames, SupportedNetworkNames())
	require.Equal(t, wantUnsupportedNames, UnsupportedNetworkNames())
}
