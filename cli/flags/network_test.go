package flags

import (
	"errors"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"

	e2m_core "github.com/ssvlabs/eth2-key-manager/core"

	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
)

// Expected selections, written out from the SSV node's network configuration and the beacon chain
// genesis fork versions rather than read from the table under test.
type wantSelection struct {
	name     string
	chainID  uint64
	contract string
	beacon   e2m_core.Network
	fork     phase0.Version
}

var (
	selHoodi = wantSelection{
		name: "hoodi", chainID: 560048, contract: "0x58410Bef803ECd7E63B23664C586A6DB72DAf59c",
		beacon: "hoodi", fork: phase0.Version{0x10, 0x00, 0x09, 0x10},
	}
	selHoodiStage = wantSelection{
		name: "hoodi-stage", chainID: 560048, contract: "0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8",
		beacon: "hoodi", fork: phase0.Version{0x10, 0x00, 0x09, 0x10},
	}
)

const wantNetworkUsage = "Network name. Supported: hoodi, hoodi-stage. Not supported by this version (use ssv-dkg v3.1.1): mainnet, prater, sepolia, holesky"

func refusedMessage(name string) string {
	return `network "` + name + `" is not supported by this version of ssv-dkg, which produces keyshares for the SSV Glamsterdam fork; supported networks: hoodi, hoodi-stage; use ssv-dkg v3.1.1 for ` + name
}

func unknownMessage(name string) string {
	return `unknown network "` + name + `"; supported networks: hoodi, hoodi-stage`
}

// cliRoute is one command that selects a network: the flag set the command registers and the
// binding it runs before doing anything else, as wired in cli/initiator.
type cliRoute struct {
	name string
	set  func(*cobra.Command)
	bind func(*cobra.Command) error
	args []string
}

func cliRoutes() []cliRoute {
	common := []string{
		"--operatorIDs", "11,22,33,44",
		"--operatorsInfo", `[{"id":11,"public_key":"x","ip":"https://127.0.0.1:3030"}]`,
		"--owner", "0xDCc846fA10C7CfCE9e6Eb37e06eD93b666cFC5E9",
		"--withdrawAddress", "0x81592c3de184a3e2c0dcb5a261bc107bfa91f494",
		"--nonce", "10",
		"--outputPath", "out",
	}
	withProofs := append(append([]string{}, common...), "--proofsFilePath", "proofs.json")
	withNewOps := append(append([]string{}, withProofs...), "--newOperatorIDs", "22,33,44,55")
	sig := []string{"--signatures", strings.Repeat("00", 65)}
	return []cliRoute{
		{"init", SetInitFlags, BindInitFlags, common},
		{"generate-resign-msg", SetGenerateResignMsgFlags, BindGenerateResignMsgFlags, withProofs},
		{"resign", SetResigningFlags, BindResigningFlags, append(append([]string{}, withProofs...), sig...)},
		{"generate-reshare-msg", SetGenerateReshareMsgFlags, BindGenerateReshareMsgFlags, withNewOps},
		{"reshare", SetReshareFlags, BindReshareFlags, append(append([]string{}, withNewOps...), sig...)},
	}
}

// parseAndBind runs a route the way its command does: a fresh command with the route's flags,
// cobra flag parsing, the optional YAML config, then the route's binding.
func parseAndBind(t *testing.T, r cliRoute, args []string) error {
	t.Helper()
	viper.Reset()
	cmd := &cobra.Command{Use: r.name, RunE: func(*cobra.Command, []string) error { return nil }}
	r.set(cmd)
	require.NoError(t, cmd.ParseFlags(args))
	if err := SetViperConfig(cmd); err != nil {
		return err
	}
	return r.bind(cmd)
}

func requireSelected(t *testing.T, want wantSelection) {
	t.Helper()
	require.Equal(t, want.name, Network)
	require.Equal(t, want.name, SelectedNetwork.Name)
	require.Equal(t, want.chainID, SelectedNetwork.ChainID)
	require.Equal(t, want.contract, SelectedNetwork.ContractAddress.Hex())
	require.Equal(t, want.beacon, SelectedNetwork.Beacon)
	require.Equal(t, want.fork, SelectedNetwork.Beacon.GenesisForkVersion())
	require.True(t, SelectedNetwork.Supported)
}

type selectionCase struct {
	label   string
	args    []string // added to the route's arguments; nil leaves --network out
	want    *wantSelection
	refused string // a network refused by name with v3.1.1 guidance
	unknown *string
}

func strp(s string) *string { return &s }

func selectionCases() []selectionCase {
	return []selectionCase{
		{label: "hoodi", args: []string{"--network", "hoodi"}, want: &selHoodi},
		{label: "hoodi-stage", args: []string{"--network", "hoodi-stage"}, want: &selHoodiStage},
		{label: "hoodi-stage_equals_form", args: []string{"--network=hoodi-stage"}, want: &selHoodiStage},
		// The default stays mainnet, so leaving the option out is refused like mainnet.
		{label: "omitted", refused: "mainnet"},
		{label: "mainnet", args: []string{"--network", "mainnet"}, refused: "mainnet"},
		{label: "prater", args: []string{"--network", "prater"}, refused: "prater"},
		{label: "sepolia", args: []string{"--network", "sepolia"}, refused: "sepolia"},
		{label: "holesky", args: []string{"--network", "holesky"}, refused: "holesky"},
		{label: "empty", args: []string{"--network", ""}, unknown: strp("")},
		{label: "devnet", args: []string{"--network", "devnet"}, unknown: strp("devnet")},
		{label: "uppercase", args: []string{"--network", "Hoodi"}, unknown: strp("Hoodi")},
		{label: "chain_id", args: []string{"--network", "560048"}, unknown: strp("560048")},
	}
}

func checkSelection(t *testing.T, c selectionCase, err error) {
	t.Helper()
	switch {
	case c.want != nil:
		require.NoError(t, err)
		requireSelected(t, *c.want)
	case c.refused != "":
		require.Error(t, err)
		require.True(t, errors.Is(err, crypto.ErrUnsupportedNetwork), "error %v is not ErrUnsupportedNetwork", err)
		require.Contains(t, err.Error(), refusedMessage(c.refused))
	default:
		require.Error(t, err)
		require.True(t, errors.Is(err, crypto.ErrUnknownNetwork), "error %v is not ErrUnknownNetwork", err)
		require.Contains(t, err.Error(), unknownMessage(*c.unknown))
	}
}

// Each command resolves --network through the release table during option parsing. The cases run
// in a seeded random order so that a value left over from an earlier parse would show up.
func TestNetworkSelection(t *testing.T) {
	type job struct {
		r cliRoute
		c selectionCase
	}
	var jobs []job
	for _, r := range cliRoutes() {
		for _, c := range selectionCases() {
			jobs = append(jobs, job{r, c})
		}
	}
	rng := rand.New(rand.NewSource(65537)) //nolint:gosec // deterministic test order
	rng.Shuffle(len(jobs), func(i, j int) { jobs[i], jobs[j] = jobs[j], jobs[i] })
	for _, j := range jobs {
		t.Run(j.r.name+"/"+j.c.label, func(t *testing.T) {
			t.Chdir(t.TempDir())
			args := append(append([]string{}, j.r.args...), j.c.args...)
			checkSelection(t, j.c, parseAndBind(t, j.r, args))
		})
	}
}

// A network given in the YAML config goes through the same resolver, and the command line still
// takes precedence over the config file.
func TestNetworkSelectionFromConfigFile(t *testing.T) {
	cases := []struct {
		label  string
		config string
		args   []string
		c      selectionCase
	}{
		{"hoodi-stage", "network: hoodi-stage\n", nil, selectionCase{want: &selHoodiStage}},
		{"mainnet", "network: mainnet\n", nil, selectionCase{refused: "mainnet"}},
		{"flag_overrides_config", "network: mainnet\n", []string{"--network", "hoodi"}, selectionCase{want: &selHoodi}},
	}
	for _, r := range cliRoutes() {
		for _, tc := range cases {
			t.Run(r.name+"/"+tc.label, func(t *testing.T) {
				t.Chdir(t.TempDir())
				require.NoError(t, os.WriteFile("config.yaml", []byte(tc.config), 0o600))
				args := append(append([]string{}, r.args...), "--configPath", "config.yaml")
				args = append(args, tc.args...)
				checkSelection(t, tc.c, parseAndBind(t, r, args))
			})
		}
	}
}

// Every command advertises the same --network help text, and keeps mainnet as the default.
func TestNetworkFlagHelp(t *testing.T) {
	for _, r := range cliRoutes() {
		t.Run(r.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: r.name}
			r.set(cmd)
			f := cmd.PersistentFlags().Lookup("network")
			require.NotNil(t, f)
			require.Equal(t, wantNetworkUsage, f.Usage)
			require.Equal(t, "mainnet", f.DefValue)
		})
	}
}

var usagePattern = regexp.MustCompile(`^Network name\. Supported: (.+)\. Not supported by this version \(use ssv-dkg v3\.1\.1\): (.+)$`)

// The help text lists exactly the names the resolver accepts, and every name it lists as not
// supported is refused with the v3.1.1 guidance.
func TestNetworkFlagHelpMatchesResolver(t *testing.T) {
	cmd := &cobra.Command{Use: "init"}
	SetInitFlags(cmd)
	m := usagePattern.FindStringSubmatch(cmd.PersistentFlags().Lookup("network").Usage)
	require.Len(t, m, 3, "help text does not have the expected form")
	advertised := strings.Split(m[1], ", ")
	refused := strings.Split(m[2], ", ")

	candidates := map[string]bool{}
	for _, n := range append(append([]string{}, advertised...), refused...) {
		candidates[n] = true
	}
	for _, n := range crypto.KnownNetworks() {
		candidates[n.Name] = true
	}
	for _, n := range []string{"mainnet", "prater", "sepolia", "holesky", "hoodi", "hoodi-stage",
		"holesky-stage", "sepolia-stage", "local-testnet", "devnet", ""} {
		candidates[n] = true
	}
	isAdvertised := map[string]bool{}
	for _, n := range advertised {
		isAdvertised[n] = true
	}
	for name := range candidates {
		_, err := crypto.ResolveNetwork(name)
		require.Equal(t, isAdvertised[name], err == nil, "help text and resolver disagree on %q (err %v)", name, err)
	}
	for _, name := range refused {
		_, err := crypto.ResolveNetwork(name)
		require.True(t, errors.Is(err, crypto.ErrUnsupportedNetwork), "%q: %v", name, err)
		require.Contains(t, err.Error(), "v3.1.1")
	}
	for _, n := range crypto.KnownNetworks() {
		if !n.Supported {
			require.Contains(t, refused, n.Name)
		}
	}
}
