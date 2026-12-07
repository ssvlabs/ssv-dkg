package initiator

// Tests that every command carries the selected deployment, its chain ID and its SSV contract,
// in the messages it sends and in the owner hash it writes.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// The Hoodi chain ID and the SSV contracts of the two Hoodi deployments.
var (
	hoodiChainID   = uint64(560048)
	hoodiContracts = map[string][20]byte{
		"hoodi":       [20]byte(common.HexToAddress("0x58410Bef803ECd7E63B23664C586A6DB72DAf59c")),
		"hoodi-stage": [20]byte(common.HexToAddress("0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8")),
	}
)

// Every request the three ceremony commands send carries the selected deployment's chain ID and
// contract, in every message.
func TestRouteSendsSelectedDeployment(t *testing.T) {
	f := loadRouteFixture(t)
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
				for _, r := range reqs {
					require.True(t, r.decodeOK, "request could not be decoded")
					require.NotEmpty(t, r.chainIDs)
					require.Len(t, r.contract, len(r.chainIDs))
					for i := range r.chainIDs {
						require.Equal(t, hoodiChainID, r.chainIDs[i])
						require.Equal(t, hoodiContracts[network], r.contract[i])
						require.Equal(t, hoodiFork, r.forks[i])
					}
				}
			})
		}
	}
}

// exampleFixture is the input of the published owner-hash examples: the fixture operators and
// their RSA-signed ceremony proofs for a 4-operator validator.
func exampleFixture(t *testing.T) routeFixture {
	t.Helper()
	proofs := []spec.SignedProof{fixtures.TestOperator1Proof4Operators, fixtures.TestOperator2Proof4Operators, fixtures.TestOperator3Proof4Operators, fixtures.TestOperator4Proof4Operators}
	var file []*wire.SignedProof
	for i := range proofs {
		file = append(file, &wire.SignedProof{SignedProof: proofs[i]})
	}
	raw, err := json.Marshal(file)
	require.NoError(t, err)
	var ops []fixtureOperator
	for _, op := range fixtures.GenerateOperators(10)[:8] {
		ops = append(ops, fixtureOperator{ID: op.ID, Key: string(op.PubKey)})
	}
	return routeFixture{operators: ops, proofsRaw: raw}
}

// The two hash-generation commands print the published hashes of the resign_single and
// reshare_single examples: owner 0x9732188A963470668C5c2DA5F889F44394a2Ad95, withdrawal to the
// owner, nonce 1, 32 ETH, on Hoodi. The same input for the other Hoodi deployment hashes
// differently.
func TestRouteOwnerHashExamples(t *testing.T) {
	f := exampleFixture(t)
	owner := "0x9732188A963470668C5c2DA5F889F44394a2Ad95"
	cases := []struct {
		route, file, extra, want string
	}{
		{"generate-resign-msg", "resign.txt", "", "f914eafbec3590dc71bf95eaa4f8030224b804d280dd05c532501ec1685b072b"},
		{"generate-reshare-msg", "reshare.txt", "5,6,7,8", "ad8d56a1f2e715363e5956cb66e27a5336352c81530a58b2077e2d0ff78efa35"},
	}
	for _, tc := range cases {
		for _, network := range []string{"hoodi", "hoodi-stage"} {
			t.Run(tc.route+"/"+network, func(t *testing.T) {
				t.Parallel()
				spy := newOperatorSpy(t)
				args := []string{
					"--operatorIDs", "1,2,3,4",
					"--operatorsInfo", f.operatorsInfo(t, spy.srv.URL),
					"--owner", owner,
					"--withdrawAddress", owner,
					"--nonce", "1",
					"--amount", fmt.Sprint(uint64(spec_crypto.MIN_ACTIVATION_BALANCE)),
					"--proofsFilePath", "proofs.json",
					"--outputPath", "out",
					"--logFilePath", "debug.log",
					"--network", network,
				}
				if tc.extra != "" {
					args = append(args, "--newOperatorIDs", tc.extra)
				}
				res := runChild(t, tc.route, args, f)
				require.Equal(t, 0, res.exit, "output:\n%s", res.output)
				require.Empty(t, spy.requests())
				got, err := os.ReadFile(filepath.Join(res.dir, "out", tc.file))
				require.NoError(t, err)
				if network == "hoodi" {
					require.Equal(t, tc.want, strings.TrimSpace(string(got)))
				} else {
					require.Len(t, strings.TrimSpace(string(got)), 64)
					require.NotEqual(t, tc.want, strings.TrimSpace(string(got)))
				}
			})
		}
	}
}
