package integration_test

// Bulk init through the init command runs one ceremony per validator, each with its own instance.
// When the ceremony of one validator fails verification, that validator sends nothing to any
// operator; the command ends with the error and writes no file. Validators whose own ceremonies
// verified may already have sent their results to their committees; the test records which.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	cli_initiator "github.com/ssvlabs/ssv-dkg/cli/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/consts"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// bulkInitChildEnv makes this test binary run the init command with the arguments it holds.
const bulkInitChildEnv = "SSV_DKG_BULK_INIT_CHILD"

// runInitCommandChild runs the init command in this process and exits with its status: 0 on
// success, 3 when it returns an error; a fatal log exits with 1.
func runInitCommandChild(args string) {
	var a []string
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		fmt.Fprintln(os.Stderr, "bad child arguments:", err)
		os.Exit(2)
	}
	// the release sets the version on the root command; the operators run the test version
	cli_initiator.StartDKG.Version = testVersion
	cli_initiator.StartDKG.SetArgs(a)
	if err := cli_initiator.StartDKG.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "init error:", err)
		os.Exit(3)
	}
	os.Exit(0)
}

// initInstanceIDs returns, by owner nonce, the instance identifier of every init request the
// operator behind p received. The caller holds p.mu.
func initInstanceIDs(t *testing.T, p *spyProxy) map[uint64][24]byte {
	out := map[uint64][24]byte{}
	for _, b := range p.bodies["/"+consts.API_INIT_URL] {
		st := &wire.SignedTransport{}
		if err := st.UnmarshalSSZ(b); err != nil {
			t.Errorf("spy: init request does not decode: %v", err)
			continue
		}
		init := &spec.Init{}
		if err := init.UnmarshalSSZ(st.Message.Data); err != nil {
			t.Errorf("spy: init message does not decode: %v", err)
			continue
		}
		id, err := utils.GetInstanceIDfromMsg(init, st.Message.Identifier, st.Signer)
		if err != nil {
			t.Errorf("spy: instance ID: %v", err)
			continue
		}
		out[init.Nonce] = id
	}
	return out
}

// wrongProofForNonce alters, in the responses of operator x, the result of the ceremony of the
// validator with the given owner nonce: its share proof is not a proof of its share.
func wrongProofForNonce(e *outputEnv, x uint64, nonce uint64) func(t *testing.T, body []byte) ([]byte, int) {
	p := e.proxies[x]
	key := e.byID[x].PrivKey
	one := func(t *testing.T, b []byte) ([]byte, bool) {
		st := &wire.SignedTransport{}
		if err := st.UnmarshalSSZ(b); err != nil || st.Message == nil || st.Message.Type != wire.OutputMessageType {
			return b, false
		}
		res := &spec.Result{}
		if err := res.UnmarshalSSZ(st.Message.Data); err != nil {
			return b, false
		}
		// The spy calls this with p.mu held.
		target, ok := initInstanceIDs(t, p)[nonce]
		if !ok || res.RequestID != target {
			return b, false
		}
		wrongShareProof(t, res)
		data, err := res.MarshalSSZ()
		if err != nil {
			t.Errorf("spy: result does not encode: %v", err)
			return b, false
		}
		st.Message.Data = data
		signed, err := st.Message.MarshalSSZ()
		if err != nil {
			t.Errorf("spy: transport does not encode: %v", err)
			return b, false
		}
		if st.Signature, err = spec_crypto.SignRSA(key, signed); err != nil {
			t.Errorf("spy: sign: %v", err)
			return b, false
		}
		out, err := st.MarshalSSZ()
		if err != nil {
			t.Errorf("spy: signed transport does not encode: %v", err)
			return b, false
		}
		return out, true
	}
	return func(t *testing.T, body []byte) ([]byte, int) {
		if out, ok := one(t, body); ok {
			return out, 1
		}
		parts, err := utils.UnflattenResponseMsgs(body)
		if err != nil {
			return body, 0
		}
		n := 0
		for i := range parts {
			if out, ok := one(t, parts[i]); ok {
				parts[i] = out
				n++
			}
		}
		if n == 0 {
			return body, 0
		}
		return utils.FlattenReponseMsgs(parts), n
	}
}

// lastLines returns the last n lines of s.
func lastLines(s string, n int) string {
	l := strings.Split(s, "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

func TestInitCommandBulkFailedValidatorSendsNothing(t *testing.T) {
	if args := os.Getenv(bulkInitChildEnv); args != "" {
		runInitCommandChild(args)
		return
	}
	t.Parallel()
	const validators = 3
	const firstNonce = uint64(20)
	ids := []uint64{11, 22, 33, 44}
	sk := newOwnerKey(t)
	e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
	x := ids[2]
	type opJSON struct {
		ID     uint64 `json:"id"`
		PubKey string `json:"public_key"`
		IP     string `json:"ip"`
	}
	var info []opJSON
	for _, op := range e.ops {
		pub, err := spec_crypto.EncodeRSAPublicKey(op.PubKey)
		require.NoError(t, err)
		info = append(info, opJSON{ID: op.ID, PubKey: string(pub), IP: op.Addr})
	}
	infoJSON, err := json.Marshal(info)
	require.NoError(t, err)

	for k := 0; k < validators; k++ {
		k := k
		t.Run(fmt.Sprintf("validator_%d_fails", k), func(t *testing.T) {
			nonce := firstNonce + uint64(10*k) //nolint:gosec // k is a small non-negative validator index
			failing := nonce + uint64(k)       //nolint:gosec // k is a small non-negative validator index
			args, err := json.Marshal([]string{
				"--operatorIDs", "11,22,33,44",
				"--operatorsInfo", string(infoJSON),
				"--owner", e.owner.Hex(),
				"--withdrawAddress", e.withdraw.Hex(),
				"--nonce", fmt.Sprint(nonce),
				"--validators", fmt.Sprint(validators),
				"--network", testNetwork.Name,
				"--outputPath", "out",
				"--logFilePath", "debug.log",
				"--tlsInsecure",
			})
			require.NoError(t, err)
			sends := e.sendCounts()
			altered := e.proxies[x].alteredCount()
			e.proxies[x].setAlter(wrongProofForNonce(e, x, failing))
			dir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run", "^TestInitCommandBulkFailedValidatorSendsNothing$") //nolint:gosec // re-runs this test binary
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), bulkInitChildEnv+"="+string(args))
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			runErr := cmd.Run()
			e.proxies[x].setAlter(nil)
			var ee *exec.ExitError
			require.True(t, errors.As(runErr, &ee), "the command fails: %v\n%s", runErr, lastLines(out.String(), 40))
			require.Contains(t, out.String(), "Failed to initiate DKG ceremony", "the command ends with the error:\n%s", lastLines(out.String(), 40))
			require.Equal(t, 1, e.proxies[x].alteredCount()-altered, "the spy altered the failing validator's result once")
			entries, err := os.ReadDir(filepath.Join(dir, "out"))
			if err == nil {
				require.Empty(t, entries, "no file is written for the invocation")
			} else {
				require.True(t, os.IsNotExist(err))
			}

			// The sends of this invocation, by validator.
			e.proxies[x].mu.Lock()
			instances := initInstanceIDs(t, e.proxies[x])
			e.proxies[x].mu.Unlock()
			byNonce := map[uint64]map[uint64]int{}
			for id, bodies := range e.sendsSince(sends) {
				for _, b := range bodies {
					r := decodeSentResult(t, id, b)
					for n, inst := range instances {
						if inst == r.data.Identifier {
							if byNonce[n] == nil {
								byNonce[n] = map[uint64]int{}
							}
							byNonce[n][id]++
						}
					}
				}
			}
			require.Empty(t, byNonce[failing], "the failed validator sends nothing")
			var lines []string
			for v := 0; v < validators; v++ {
				n := nonce + uint64(v) //nolint:gosec // v is a small non-negative validator index
				total := 0
				for _, c := range byNonce[n] {
					total += c
				}
				lines = append(lines, fmt.Sprintf("validator %d (nonce %d): %d sends %v", v, n, total, byNonce[n]))
			}
			sort.Strings(lines)
			t.Logf("bulk init, validator %d failing: exit %d; %s", k, ee.ExitCode(), strings.Join(lines, "; "))
		})
	}
}
