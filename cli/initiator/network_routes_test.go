package initiator

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// Each command runs in a child process of this test binary: the real cobra command with its real
// flags and RunE, against a TLS server standing in for every operator. A child process is needed
// because a failed ceremony ends the command with a fatal log, which exits the process.

const routeChildEnv = "SSV_DKG_NETWORK_ROUTE_CHILD"

// routeErrorExit is the child's exit status when the command returned an error.
const routeErrorExit = 3

type routeChild struct {
	Route string   `json:"route"`
	Args  []string `json:"args"`
}

func TestMain(m *testing.M) {
	if childSpec := os.Getenv(routeChildEnv); childSpec != "" {
		os.Exit(runRouteChild(childSpec))
	}
	os.Exit(m.Run())
}

func runRouteChild(s string) int {
	var c routeChild
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		fmt.Fprintln(os.Stderr, "bad child spec:", err)
		return 2
	}
	cmds := map[string]*cobra.Command{
		"init":                 StartDKG,
		"generate-resign-msg":  GenerateResignMsg,
		"resign":               StartResigning,
		"generate-reshare-msg": GenerateReshareMsg,
		"reshare":              StartReshare,
	}
	cmd, ok := cmds[c.Route]
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown route", c.Route)
		return 2
	}
	cmd.SetArgs(c.Args)
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "route error:", err)
		return routeErrorExit
	}
	return 0
}

// A stored 4-operator ceremony: its proofs and the operators' public keys.
const fixtureDir = "../../integration_test/stubs/bulk/4/ceremony-2024-10-21--09-58-59.609/000010-0x838d347c9a4ed818f0f8f4e285116bf74cbaa83bca562c385c512c02e68a7bf338119a389a352e6f30741760e3cdc3d3"

var (
	fixtureOwner    = common.HexToAddress("0xDCc846fA10C7CfCE9e6Eb37e06eD93b666cFC5E9")
	fixtureWithdraw = common.HexToAddress("0x81592c3de184a3e2c0dcb5a261bc107bfa91f494")
	fixtureNonce    = uint64(10)
	// Hoodi beacon chain genesis fork version; both Hoodi deployments sign with it.
	hoodiFork = [4]byte{0x10, 0x00, 0x09, 0x10}
)

type fixtureOperator struct {
	ID  uint64 `json:"id"`
	Key string `json:"operatorKey"`
}

type routeFixture struct {
	operators []fixtureOperator // 11, 22, 33, 44 from the ceremony, then a new operator 55
	proofs    []*spec.SignedProof
	proofsRaw []byte
}

func loadRouteFixture(t *testing.T) routeFixture {
	t.Helper()
	ksRaw, err := os.ReadFile(filepath.Join(fixtureDir, "keyshares.json"))
	require.NoError(t, err)
	var ks struct {
		Shares []struct {
			Data struct {
				Operators []fixtureOperator `json:"operators"`
			} `json:"data"`
		} `json:"shares"`
	}
	require.NoError(t, json.Unmarshal(ksRaw, &ks))
	require.Len(t, ks.Shares, 1)
	ops := ks.Shares[0].Data.Operators
	require.Len(t, ops, 4)

	_, newPub, err := spec_crypto.GenerateRSAKeys()
	require.NoError(t, err)
	newKey, err := spec_crypto.EncodeRSAPublicKey(newPub)
	require.NoError(t, err)
	ops = append(ops, fixtureOperator{ID: 55, Key: string(newKey)})

	proofsRaw, err := os.ReadFile(filepath.Join(fixtureDir, "proofs.json"))
	require.NoError(t, err)
	all, err := wire.LoadProofs(filepath.Join(fixtureDir, "proofs.json"))
	require.NoError(t, err)
	require.Len(t, all, 1)
	require.Len(t, all[0], 4)
	return routeFixture{operators: ops, proofs: all[0], proofsRaw: proofsRaw}
}

func (f routeFixture) operatorsInfo(t *testing.T, addr string) string {
	t.Helper()
	type opJSON struct {
		ID     uint64 `json:"id"`
		PubKey string `json:"public_key"`
		IP     string `json:"ip"`
	}
	var list []opJSON
	for _, op := range f.operators {
		list = append(list, opJSON{ID: op.ID, PubKey: op.Key, IP: addr})
	}
	b, err := json.Marshal(list)
	require.NoError(t, err)
	return string(b)
}

func (f routeFixture) specOperators(t *testing.T, ids ...uint64) []*spec.Operator {
	t.Helper()
	var out []*spec.Operator
	for _, id := range ids {
		for _, op := range f.operators {
			if op.ID != id {
				continue
			}
			pk, err := spec_crypto.ParseRSAPublicKey([]byte(op.Key))
			require.NoError(t, err)
			enc, err := spec_crypto.EncodeRSAPublicKey(pk)
			require.NoError(t, err)
			out = append(out, &spec.Operator{ID: id, PubKey: enc})
		}
	}
	require.Len(t, out, len(ids))
	return out
}

// spyRequest is one request an operator would have received, decoded.
type spyRequest struct {
	path     string
	msgType  wire.TransportType
	forks    [][4]byte
	owners   []common.Address
	nonces   []uint64
	valPubs  [][]byte
	newOpIDs [][]uint64
	chainIDs []uint64
	contract [][20]byte
	decodeOK bool
}

type operatorSpy struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []spyRequest
}

func newOperatorSpy(t *testing.T) *operatorSpy {
	t.Helper()
	s := &operatorSpy{}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, decodeSpyRequest(r.URL.Path, body))
		s.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("operator stand-in refuses every request"))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *operatorSpy) requests() []spyRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]spyRequest{}, s.reqs...)
}

func decodeSpyRequest(path string, body []byte) spyRequest {
	req := spyRequest{path: path}
	st := &wire.SignedTransport{}
	if err := st.UnmarshalSSZ(body); err != nil || st.Message == nil {
		return req
	}
	req.msgType = st.Message.Type
	switch st.Message.Type {
	case wire.InitMessageType:
		init := &spec.Init{}
		if err := init.UnmarshalSSZ(st.Message.Data); err != nil {
			return req
		}
		req.forks = append(req.forks, init.Fork)
		req.owners = append(req.owners, init.Owner)
		req.nonces = append(req.nonces, init.Nonce)
		req.chainIDs = append(req.chainIDs, init.ChainID)
		req.contract = append(req.contract, init.ContractAddress)
	case wire.SignedResignMessageType:
		sr := &wire.SignedResign{}
		if err := sr.UnmarshalSSZ(st.Message.Data); err != nil {
			return req
		}
		for _, m := range sr.Messages {
			req.forks = append(req.forks, m.Resign.Fork)
			req.owners = append(req.owners, m.Resign.Owner)
			req.nonces = append(req.nonces, m.Resign.Nonce)
			req.valPubs = append(req.valPubs, m.Resign.ValidatorPubKey)
			req.chainIDs = append(req.chainIDs, m.Resign.ChainID)
			req.contract = append(req.contract, m.Resign.ContractAddress)
		}
	case wire.SignedReshareMessageType:
		sr := &wire.SignedReshare{}
		if err := sr.UnmarshalSSZ(st.Message.Data); err != nil {
			return req
		}
		for _, m := range sr.Messages {
			req.forks = append(req.forks, m.Reshare.Fork)
			req.owners = append(req.owners, m.Reshare.Owner)
			req.nonces = append(req.nonces, m.Reshare.Nonce)
			req.valPubs = append(req.valPubs, m.Reshare.ValidatorPubKey)
			req.chainIDs = append(req.chainIDs, m.Reshare.ChainID)
			req.contract = append(req.contract, m.Reshare.ContractAddress)
			var ids []uint64
			for _, op := range m.Reshare.NewOperators {
				ids = append(ids, op.ID)
			}
			req.newOpIDs = append(req.newOpIDs, ids)
		}
	default:
		return req
	}
	req.decodeOK = true
	return req
}

// routeArgs gives every command the same valid arguments apart from --network, so that only the
// network selection differs between a refused run and an accepted one.
func routeArgs(t *testing.T, route string, f routeFixture, spyURL string) []string {
	t.Helper()
	args := []string{
		"--operatorIDs", "11,22,33,44",
		"--operatorsInfo", f.operatorsInfo(t, spyURL),
		"--owner", fixtureOwner.Hex(),
		"--withdrawAddress", fixtureWithdraw.Hex(),
		"--nonce", fmt.Sprint(fixtureNonce),
		"--outputPath", "out",
		"--logFilePath", "debug.log",
	}
	switch route {
	case "init":
		args = append(args, "--tlsInsecure")
	case "generate-resign-msg":
		args = append(args, "--proofsFilePath", "proofs.json")
	case "resign":
		args = append(args, "--proofsFilePath", "proofs.json", "--tlsInsecure", "--signatures", strings.Repeat("00", 65))
	case "generate-reshare-msg":
		args = append(args, "--proofsFilePath", "proofs.json", "--newOperatorIDs", "22,33,44,55")
	case reshareRoute:
		args = append(args, "--proofsFilePath", "proofs.json", "--newOperatorIDs", "22,33,44,55", "--tlsInsecure", "--signatures", strings.Repeat("00", 65))
	default:
		t.Fatalf("unknown route %s", route)
	}
	return args
}

type childResult struct {
	dir    string
	exit   int
	output string
}

func runChild(t *testing.T, route string, args []string, f routeFixture) childResult {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "proofs.json"), f.proofsRaw, 0o600))
	childSpec, err := json.Marshal(routeChild{Route: route, Args: args})
	require.NoError(t, err)
	cmd := exec.Command(os.Args[0]) //nolint:gosec // re-runs this test binary
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), routeChildEnv+"="+string(childSpec))
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	exit := 0
	if err != nil {
		var ee *exec.ExitError
		require.True(t, errors.As(err, &ee), "child did not run: %v", err)
		exit = ee.ExitCode()
	}
	return childResult{dir: dir, exit: exit, output: out.String()}
}

var routes = []string{"init", "generate-resign-msg", "resign", "generate-reshare-msg", "reshare"}

// reshareRoute is the reshare command, the one route that also reaches the new committee.
const reshareRoute = "reshare"

var hashPattern = regexp.MustCompile(`[0-9a-fA-F]{64}`)

func refusedMessage(name string) string {
	return `network "` + name + `" is not supported by this version of ssv-dkg, which produces keyshares for the SSV Glamsterdam fork; supported networks: hoodi, hoodi-stage; use ssv-dkg v3.1.1 for ` + name
}

func unknownMessage(name string) string {
	return `unknown network "` + name + `"; supported networks: hoodi, hoodi-stage`
}

// A refused or unknown network ends every command before it sends a request, starts a ceremony
// or writes or prints an owner message hash.
func TestRouteRefusesNetworkBeforeAnyRequest(t *testing.T) {
	f := loadRouteFixture(t)
	selections := []struct {
		label string
		args  []string
		msg   string
	}{
		{"omitted", nil, refusedMessage("mainnet")},
		{"mainnet", []string{"--network", "mainnet"}, refusedMessage("mainnet")},
		{"prater", []string{"--network", "prater"}, refusedMessage("prater")},
		{"sepolia", []string{"--network", "sepolia"}, refusedMessage("sepolia")},
		{"holesky", []string{"--network", "holesky"}, refusedMessage("holesky")},
		{"devnet", []string{"--network", "devnet"}, unknownMessage("devnet")},
	}
	for _, route := range routes {
		for _, sel := range selections {
			t.Run(route+"/"+sel.label, func(t *testing.T) {
				t.Parallel()
				spy := newOperatorSpy(t)
				args := append(routeArgs(t, route, f, spy.srv.URL), sel.args...)
				res := runChild(t, route, args, f)

				require.Equal(t, routeErrorExit, res.exit, "output:\n%s", res.output)
				require.Contains(t, res.output, sel.msg)
				require.Empty(t, spy.requests(), "a request reached an operator")

				var written []string
				require.NoError(t, filepath.Walk(res.dir, func(p string, info os.FileInfo, err error) error {
					if err != nil {
						return err
					}
					base := filepath.Base(p)
					if base == "resign.txt" || base == "reshare.txt" || strings.HasPrefix(base, "ceremony-") ||
						base == "keyshares.json" || base == "deposit_data.json" {
						written = append(written, p)
					}
					return nil
				}))
				require.Empty(t, written, "output written for a refused network")

				logs := res.output
				if b, err := os.ReadFile(filepath.Join(res.dir, "debug.log")); err == nil {
					logs += string(b)
				}
				require.Empty(t, hashPattern.FindAllString(logs, -1), "a hash was printed")
				for _, s := range []string{"message hash generated", "Starting", "sending", "phase 1"} {
					require.NotContains(t, logs, s)
				}
			})
		}
	}
}

// The same arguments with an enabled network reach the operators, and the request carries the Hoodi
// beacon fork version for both Hoodi deployments.
func TestRouteSendsSelectedNetwork(t *testing.T) {
	f := loadRouteFixture(t)
	wantPath := map[string]string{"init": "/init", "resign": "/resign", "reshare": "/reshare"}
	for _, route := range []string{"init", "resign", "reshare"} {
		for _, network := range []string{"hoodi", "hoodi-stage"} {
			t.Run(route+"/"+network, func(t *testing.T) {
				t.Parallel()
				spy := newOperatorSpy(t)
				args := append(routeArgs(t, route, f, spy.srv.URL), "--network", network)
				res := runChild(t, route, args, f)
				require.NotEqual(t, 0, res.exit, "the stand-in operators refuse, so the command must fail")

				reqs := spy.requests()
				require.NotEmpty(t, reqs, "no request reached an operator; output:\n%s", res.output)
				ops := 4
				if route == reshareRoute {
					ops = 5 // old and new committees together
				}
				require.Len(t, reqs, ops)
				for _, r := range reqs {
					require.Equal(t, wantPath[route], r.path)
					require.True(t, r.decodeOK, "request could not be decoded")
					require.Len(t, r.forks, 1)
					require.Equal(t, hoodiFork, r.forks[0])
					require.Equal(t, fixtureOwner, r.owners[0])
					require.Equal(t, fixtureNonce, r.nonces[0])
					if route != "init" {
						require.Equal(t, f.proofs[0].Proof.ValidatorPubKey, r.valPubs[0])
					}
					if route == reshareRoute {
						require.Equal(t, []uint64{22, 33, 44, 55}, r.newOpIDs[0])
					}
				}
			})
		}
	}
}

// The message-generation commands work offline: with an enabled network they send nothing and write
// the hash of the messages built for the Hoodi beacon fork version and the selected deployment's
// chain ID and contract, computed here independently.
func TestRouteWritesHashForSelectedNetwork(t *testing.T) {
	f := loadRouteFixture(t)
	creds := spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, fixtureWithdraw)
	amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)
	valPub := f.proofs[0].Proof.ValidatorPubKey

	resign := &wire.ResignMessage{
		Operators: f.specOperators(t, 11, 22, 33, 44),
		Resign: &spec.Resign{
			ValidatorPubKey:       valPub,
			Fork:                  hoodiFork,
			WithdrawalCredentials: creds,
			Owner:                 fixtureOwner,
			Nonce:                 fixtureNonce,
			Amount:                amount,
			ChainID:               hoodiChainID,
		},
		Proofs: f.proofs,
	}
	reshare := &wire.ReshareMessage{
		Reshare: &spec.Reshare{
			ValidatorPubKey:       valPub,
			OldOperators:          f.specOperators(t, 11, 22, 33, 44),
			NewOperators:          f.specOperators(t, 22, 33, 44, 55),
			OldT:                  3,
			NewT:                  3,
			Fork:                  hoodiFork,
			WithdrawalCredentials: creds,
			Owner:                 fixtureOwner,
			Nonce:                 fixtureNonce,
			Amount:                amount,
			ChainID:               hoodiChainID,
		},
		Proofs: f.proofs,
	}
	hashOf := func(m interface{ MarshalSSZ() ([]byte, error) }) string {
		b, err := m.MarshalSSZ()
		require.NoError(t, err)
		return hex.EncodeToString(eth_crypto.Keccak256(b))
	}
	want := map[string]map[string]string{"generate-resign-msg": {}, "generate-reshare-msg": {}}
	for network, contract := range hoodiContracts {
		resign.Resign.ContractAddress = contract
		reshare.Reshare.ContractAddress = contract
		want["generate-resign-msg"][network] = hashOf(resign)
		want["generate-reshare-msg"][network] = hashOf(reshare)
	}
	require.NotEqual(t, want["generate-resign-msg"]["hoodi"], want["generate-resign-msg"]["hoodi-stage"])
	require.NotEqual(t, want["generate-reshare-msg"]["hoodi"], want["generate-reshare-msg"]["hoodi-stage"])
	file := map[string]string{"generate-resign-msg": "resign.txt", "generate-reshare-msg": "reshare.txt"}

	for _, route := range []string{"generate-resign-msg", "generate-reshare-msg"} {
		for _, network := range []string{"hoodi", "hoodi-stage"} {
			t.Run(route+"/"+network, func(t *testing.T) {
				t.Parallel()
				spy := newOperatorSpy(t)
				args := append(routeArgs(t, route, f, spy.srv.URL), "--network", network)
				res := runChild(t, route, args, f)
				require.Equal(t, 0, res.exit, "output:\n%s", res.output)
				require.Empty(t, spy.requests())
				got, err := os.ReadFile(filepath.Join(res.dir, "out", file[route]))
				require.NoError(t, err)
				require.Equal(t, want[route][network], string(got))
			})
		}
	}
}

// Each command's --help shows the supported and refused networks and the mainnet default.
func TestRouteHelpListsNetworks(t *testing.T) {
	f := loadRouteFixture(t)
	const usage = "Network name. Supported: hoodi, hoodi-stage. Not supported by this version (use ssv-dkg v3.1.1): mainnet, prater, sepolia, holesky"
	for _, route := range routes {
		t.Run(route, func(t *testing.T) {
			t.Parallel()
			res := runChild(t, route, []string{"--help"}, f)
			require.Equal(t, 0, res.exit, "output:\n%s", res.output)
			require.Contains(t, res.output, `--network string`)
			require.Contains(t, res.output, usage+` (default "mainnet")`)
		})
	}
}
