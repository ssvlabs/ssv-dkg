package integration_test

// An operator stores a /results message only when it is the verified output of the ceremony
// instance it names: the deployment, owner, nonce, validator key, operators and the operator's
// own share all come from that authenticated instance, and the file passes the full check. A
// legacy file, a valid file of another instance or a file that fails any check is refused, the
// operator stores nothing, and the initiator is told the same thing every time.

import (
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/consts"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/operator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// signResult signs a result message as an initiator does, with key.
func signResult(t *testing.T, key *rsa.PrivateKey, rd *wire.ResultData) []byte {
	t.Helper()
	data, err := rd.MarshalSSZ()
	require.NoError(t, err)
	tr := &wire.Transport{Type: wire.ResultMessageType, Identifier: rd.Identifier, Data: data, Version: []byte(testVersion)}
	b, err := tr.MarshalSSZ()
	require.NoError(t, err)
	sig, err := spec_crypto.SignRSA(key, b)
	require.NoError(t, err)
	pub, err := spec_crypto.EncodeRSAPublicKey(&key.PublicKey)
	require.NoError(t, err)
	out, err := (&wire.SignedTransport{Message: tr, Signer: pub, Signature: sig}).MarshalSSZ()
	require.NoError(t, err)
	return out
}

func cloneResultData(t *testing.T, rd *wire.ResultData) *wire.ResultData {
	t.Helper()
	b, err := rd.MarshalSSZ()
	require.NoError(t, err)
	out := &wire.ResultData{}
	require.NoError(t, out.UnmarshalSSZ(b))
	return out
}

// editKeyshares changes the keyshares of a result message; the edited file is encoded the way the
// initiator encodes it.
func editKeyshares(t *testing.T, rd *wire.ResultData, edit func(ks *wire.KeySharesCLI)) {
	t.Helper()
	ks := &wire.KeySharesCLI{}
	require.NoError(t, json.Unmarshal(rd.KeysharesData, ks))
	edit(ks)
	rd.KeysharesData = mustJSON(t, ks)
}

// editSharesData changes the shares data of a result message.
func editSharesData(t *testing.T, rd *wire.ResultData, edit func(sd []byte) []byte) {
	t.Helper()
	editKeyshares(t, rd, func(ks *wire.KeySharesCLI) {
		b, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].Payload.SharesData, "0x"))
		require.NoError(t, err)
		ks.Shares[0].Payload.SharesData = "0x" + hex.EncodeToString(edit(b))
	})
}

func sharesDataOfResult(t *testing.T, rd *wire.ResultData) []byte {
	t.Helper()
	ks := &wire.KeySharesCLI{}
	require.NoError(t, json.Unmarshal(rd.KeysharesData, ks))
	b, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].Payload.SharesData, "0x"))
	require.NoError(t, err)
	return b
}

type receiverCase struct {
	name string
	// message returns the signed /results message to submit.
	message func(t *testing.T) []byte
	// wantErr are texts the operator's own (unmasked) error must hold; notOperator says it names
	// no committee operator.
	wantErr     []string
	notOperator bool
}

func TestResultsReceiverStoresOnlyItsInstanceOutput(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(outputSeed)) //nolint:gosec // fixed seed
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		xi := rng.Intn(n)
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			ids := defaultOperatorIDs[:n]
			e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			x := ids[xi]
			j := (xi + 1) % n // another operator of the committee
			srv := e.byID[x]
			clnt := e.newInitiator(t)
			// run returns the result message the initiator sent to operator x for one init.
			run := func(t *testing.T, network crypto.Network, owner common.Address, nonce uint64) *sentResult {
				t.Helper()
				sends := e.sendCounts()
				_, _, _, err := clnt.StartDKG(spec.NewID(), eth1Creds(e.withdraw), ids, network, owner, nonce, outputAmount)
				require.NoError(t, err)
				got := e.sendsSince(sends)[x]
				require.Len(t, got, 1)
				return decodeSentResult(t, x, got[0])
			}
			// The other instances run first, so that A's instance is the newest when its result is
			// sent again below.
			sameOwnerNonce := run(t, testNetwork, e.owner, 5)
			otherNonce := run(t, testNetwork, e.owner, 6)
			otherOwner := run(t, testNetwork, newEthAddress(t), 5)
			otherDeployment := run(t, stageNetwork, e.owner, 5)
			a := run(t, testNetwork, e.owner, 5)
			for _, r := range []*sentResult{a, sameOwnerNonce, otherNonce, otherOwner, otherDeployment} {
				require.Len(t, sharesDataOfResult(t, r.data), 96+400*n, "the initiator sends shares data with share proofs")
			}
			require.Len(t, storedKeyshares(t, srv.Srv.OutputPath), 5)

			// asInstanceA gives the body of another message the identifier of A's instance.
			asInstanceA := func(other *sentResult) func(t *testing.T) []byte {
				return func(t *testing.T) []byte {
					rd := cloneResultData(t, other.data)
					rd.Identifier = a.data.Identifier
					return signResult(t, clnt.PrivateKey, rd)
				}
			}
			edited := func(edit func(t *testing.T, rd *wire.ResultData)) func(t *testing.T) []byte {
				return func(t *testing.T) []byte {
					rd := cloneResultData(t, a.data)
					edit(t, rd)
					return signResult(t, clnt.PrivateKey, rd)
				}
			}
			other := sharesDataOfResult(t, sameOwnerNonce.data)
			pkAt := func(i int) (int, int) { return 96 + 48*i, 96 + 48*(i+1) }
			proofAt := func(i int) (int, int) { return 96 + 304*n + 96*i, 96 + 304*n + 96*(i+1) }
			replace := func(lo, hi int, with []byte) func(t *testing.T, rd *wire.ResultData) {
				return func(t *testing.T, rd *wire.ResultData) {
					editSharesData(t, rd, func(sd []byte) []byte {
						out := append([]byte(nil), sd...)
						copy(out[lo:hi], with)
						return out
					})
				}
			}
			identity := make([]byte, 48)
			identity[0] = 0xc0
			otherKey, err := rsa.GenerateKey(randReader{rng}, 2048)
			require.NoError(t, err)

			cases := []receiverCase{
				{name: "legacy_file", message: edited(func(t *testing.T, rd *wire.ResultData) {
					editKeyshares(t, rd, func(ks *wire.KeySharesCLI) {
						ks.Version = "v1.2.0"
						ks.Shares[0].ShareData.ChainID, ks.Shares[0].ShareData.ContractAddress = nil, nil
						ks.Shares[0].Payload.SharesData = ks.Shares[0].Payload.SharesData[:2+2*(96+304*n)]
					})
				}), wantErr: []string{"v1.2.0"}},
				{name: "legacy_version_with_share_proofs", message: edited(func(t *testing.T, rd *wire.ResultData) {
					editKeyshares(t, rd, func(ks *wire.KeySharesCLI) { ks.Version = "v1.1.0" })
				}), wantErr: []string{"v1.1.0"}},
				{name: "unknown_version", message: edited(func(t *testing.T, rd *wire.ResultData) {
					editKeyshares(t, rd, func(ks *wire.KeySharesCLI) { ks.Version = "v2.0.1" })
				}), wantErr: []string{"v2.0.1"}},
				{name: "no_deployment", message: edited(func(t *testing.T, rd *wire.ResultData) {
					editKeyshares(t, rd, func(ks *wire.KeySharesCLI) { ks.Shares[0].ShareData.ChainID = nil })
				}), wantErr: []string{"chainId"}},
				{name: "other_instance_same_owner_and_nonce", message: asInstanceA(sameOwnerNonce)},
				{name: "other_instance_other_nonce", message: asInstanceA(otherNonce)},
				{name: "other_instance_other_owner", message: asInstanceA(otherOwner)},
				{name: "other_instance_other_deployment", message: asInstanceA(otherDeployment)},
				{name: "other_instance_deposit_data", message: edited(func(t *testing.T, rd *wire.ResultData) { rd.DepositData = sameOwnerNonce.data.DepositData })},
				{name: "other_instance_proofs", message: edited(func(t *testing.T, rd *wire.ResultData) { rd.Proofs = sameOwnerNonce.data.Proofs })},
				{name: "other_operators", message: edited(func(t *testing.T, rd *wire.ResultData) {
					rd.Operators[j] = &spec.Operator{ID: rd.Operators[j].ID, PubKey: e.specOps(t, ids)[xi].PubKey}
				})},
				{name: "step_length", message: edited(func(t *testing.T, rd *wire.ResultData) {
					editSharesData(t, rd, func(sd []byte) []byte { return sd[:len(sd)-1] })
				}), wantErr: []string{"length step"}},
				{name: "step_encoding", message: edited(func(t *testing.T, rd *wire.ResultData) {
					lo, hi := pkAt(j)
					replace(lo, hi, identity)(t, rd)
				}), wantErr: []string{"encoding step", fmt.Sprintf("operator %d", ids[j])}},
				{name: "step_registration_signature", message: edited(replace(0, 96, other[:96])), wantErr: []string{"registration signature step"}},
				{name: "step_reconstruction", message: edited(func(t *testing.T, rd *wire.ResultData) {
					lo, hi := pkAt(j)
					replace(lo, hi, other[lo:hi])(t, rd)
				}), wantErr: []string{"share key reconstruction step"}, notOperator: true},
				{name: "step_share_proof", message: edited(func(t *testing.T, rd *wire.ResultData) {
					lo, hi := proofAt(j)
					replace(lo, hi, other[lo:hi])(t, rd)
				}), wantErr: []string{"share proof step", fmt.Sprintf("operator %d", ids[j])}},
				{name: "other_initiator", message: func(t *testing.T) []byte { return signResult(t, otherKey, cloneResultData(t, a.data)) }},
			}

			var masked string
			repeat := func(t *testing.T) {
				t.Helper()
				before := snapshotDir(t, srv.Srv.OutputPath)
				_, errs := clnt.SendToAll(consts.API_RESULTS_URL, a.body, []*spec.Operator{{ID: x}})
				require.Empty(t, errs, "a repeated valid result is stored again")
				added := newFiles(before, snapshotDir(t, srv.Srv.OutputPath))
				require.Len(t, added, 5, "one directory with its three files: %v", added)
				stored := storedKeyshares(t, srv.Srv.OutputPath)
				require.Equal(t, string(a.data.KeysharesData)+"\n", stored[len(stored)-1].content, "the same bytes again")
			}
			repeat(t)
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					body := c.message(t)
					st := &wire.SignedTransport{}
					require.NoError(t, st.UnmarshalSSZ(body))
					// the operator's own error, with nothing stored
					scratch := t.TempDir()
					err := srv.Srv.State.SaveResultData(st, scratch)
					require.Error(t, err)
					for _, s := range c.wantErr {
						require.ErrorContains(t, err, s)
					}
					if c.notOperator {
						for _, id := range ids {
							require.NotContains(t, err.Error(), fmt.Sprintf("operator %d", id))
						}
					}
					require.Equal(t, map[string]string{"./": "dir"}, snapshotDir(t, scratch))
					// what the initiator sees, with nothing stored
					before := snapshotDir(t, srv.Srv.OutputPath)
					_, errs := clnt.SendToAll(consts.API_RESULTS_URL, body, []*spec.Operator{{ID: x}})
					require.Len(t, errs, 1)
					require.ErrorContains(t, errs[x], "failed to write results")
					if masked == "" {
						masked = errs[x].Error()
					}
					require.Equal(t, masked, errs[x].Error(), "every refusal looks the same to the initiator")
					require.Equal(t, before, snapshotDir(t, srv.Srv.OutputPath), "nothing stored")
					repeat(t)
				})
			}
			t.Run("restarted_operator", func(t *testing.T) {
				// A restarted operator holds no instance; the late result names none it has.
				srv.Srv.State.Mtx.Lock()
				srv.Srv.State.Instances = map[operator.InstanceID]operator.Instance{}
				srv.Srv.State.InstanceInitTime = map[operator.InstanceID]time.Time{}
				srv.Srv.State.Mtx.Unlock()
				before := snapshotDir(t, srv.Srv.OutputPath)
				_, errs := clnt.SendToAll(consts.API_RESULTS_URL, a.body, []*spec.Operator{{ID: x}})
				require.Len(t, errs, 1)
				require.Equal(t, masked, errs[x].Error())
				require.Equal(t, before, snapshotDir(t, srv.Srv.OutputPath), "nothing stored")
				// control: a new ceremony is stored
				after := run(t, testNetwork, e.owner, 7)
				stored := storedKeyshares(t, srv.Srv.OutputPath)
				require.Equal(t, string(after.data.KeysharesData)+"\n", stored[len(stored)-1].content)
			})
		})
	}
}

type storedFile struct {
	path    string
	content string
}

// storedKeyshares returns every keyshares.json under dir, in the order they were written.
func storedKeyshares(t *testing.T, dir string) []storedFile {
	t.Helper()
	var out []storedFile
	var paths []string
	for p := range snapshotDir(t, dir) {
		if strings.HasSuffix(p, "/keyshares.json") {
			paths = append(paths, p)
		}
	}
	for _, p := range paths {
		b, err := os.ReadFile(dir + "/" + p) //nolint:gosec // file listed from the test's own storage directory
		require.NoError(t, err)
		out = append(out, storedFile{path: p, content: string(b)})
	}
	sortByModTime(t, dir, out)
	return out
}

func sortByModTime(t *testing.T, dir string, files []storedFile) {
	t.Helper()
	mod := map[string]int64{}
	for _, f := range files {
		st, err := os.Stat(dir + "/" + f.path)
		require.NoError(t, err)
		mod[f.path] = st.ModTime().UnixNano()
	}
	for i := 1; i < len(files); i++ {
		for k := i; k > 0 && (mod[files[k].path] < mod[files[k-1].path] || (mod[files[k].path] == mod[files[k-1].path] && files[k].path < files[k-1].path)); k-- {
			files[k], files[k-1] = files[k-1], files[k]
		}
	}
}

// randReader reads from a seeded source, for keys that only need to differ.
type randReader struct{ r *rand.Rand }

func (r randReader) Read(p []byte) (int, error) { return r.r.Read(p) }

// Two ceremonies at once on the same operators keep their own instances and their own bytes.
func TestOverlappingCeremoniesKeepTheirOwnOutput(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(outputSeed)) //nolint:gosec // fixed seed
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		order := rng.Perm(2) // the order in which the two ceremonies start
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			ids := defaultOperatorIDs[:n]
			e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			committee := e.specOps(t, ids)
			concurrently := func(t *testing.T, run func(t *testing.T, k int) *validatorOutput) []*validatorOutput {
				out := make([]*validatorOutput, 2)
				var wg sync.WaitGroup
				for _, k := range order {
					k := k
					wg.Add(1)
					go func() {
						defer wg.Done()
						out[k] = run(t, k)
					}()
				}
				wg.Wait()
				require.NotNil(t, out[0])
				require.NotNil(t, out[1])
				return out
			}
			var inits []*validatorOutput
			t.Run("init", func(t *testing.T) {
				sends, before := e.sendCounts(), e.snapshot(t)
				inits = concurrently(t, func(t *testing.T, k int) *validatorOutput {
					v, err := e.runInit(t, ids, testNetwork, uint64(300+k)) //nolint:gosec // small values
					if err != nil {
						t.Errorf("init %d: %v", k, err)
						return nil
					}
					return v
				})
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: committee, nonces: []uint64{300, 301}}, inits, sends, before)
			})
			require.Len(t, inits, 2)
			t.Run("resign", func(t *testing.T) {
				proofs := specProofsOf(inits)
				sends, before := e.sendCounts(), e.snapshot(t)
				out := concurrently(t, func(t *testing.T, k int) *validatorOutput {
					msgs := e.resignMessages(t, ids, testNetwork, proofs[k:k+1], []uint64{uint64(400 + k)}, outputAmount) //nolint:gosec // small values
					res, err := e.runResign(t, sk, msgs)
					if err != nil {
						t.Errorf("resign %d: %v", k, err)
						return nil
					}
					return res[0]
				})
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: committee, nonces: []uint64{400, 401}, validator: validatorKeys(proofs)}, out, sends, before)
			})
		})
	}
}

// The same owner-signed resign request runs again: each run encrypts the shares afresh, and each
// output is verified, sent and stored as its own.
func TestRepeatedResignRequestFreshEncryption(t *testing.T) {
	t.Parallel()
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			ids := defaultOperatorIDs[:n]
			e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			v, err := e.runInit(t, ids, testNetwork, 1)
			require.NoError(t, err)
			proofs := [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}
			msgs := e.resignMessages(t, ids, testNetwork, proofs, []uint64{2}, outputAmount)
			var shares []string
			for i := 0; i < 2; i++ {
				sends, before := e.sendCounts(), e.snapshot(t)
				out, err := e.runResign(t, sk, msgs)
				require.NoError(t, err)
				requireOutputCopies(t, e, &expectedOutput{network: testNetwork, owner: e.owner, withdraw: e.withdraw, committee: e.specOps(t, ids), nonces: []uint64{2}, validator: validatorKeys(proofs)}, out, sends, before)
				shares = append(shares, out[0].keyshares.Shares[0].Payload.SharesData)
			}
			require.NotEqual(t, shares[0], shares[1], "fresh encryption")
		})
	}
}

// One owner-signed resign request runs twice. The two instances are for the same validator, owner,
// nonce and committee, and each makes a valid output for that one registration; the outputs differ
// only in the encryption of the shares, in the keyshares and in the proofs. An operator stores,
// for an instance, only the output that carries the share it made in that instance.
func TestResultsReceiverRefusesOtherInstanceOfSameRegistration(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewSource(outputSeed)) //nolint:gosec // fixed seed
	for _, n := range []int{4, 7, 10, 13} {
		n := n
		xi := rng.Intn(n)
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			sk := newOwnerKey(t)
			ids := defaultOperatorIDs[:n]
			e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
			x := ids[xi]
			srv := e.byID[x]
			v, err := e.runInit(t, ids, testNetwork, 1)
			require.NoError(t, err)
			proofs := [][]*spec.SignedProof{toSpecSignedProofs(v.proofs)}
			msgs := e.resignMessages(t, ids, testNetwork, proofs, []uint64{2}, outputAmount)
			clnt := e.newInitiator(t)
			// run returns the result message the initiator sent to operator x for one resign.
			run := func(t *testing.T) *sentResult {
				t.Helper()
				sends := e.sendCounts()
				_, _, _, err := executeResign(t, clnt, msgs, sk)
				require.NoError(t, err)
				got := e.sendsSince(sends)[x]
				require.Len(t, got, 1)
				return decodeSentResult(t, x, got[0])
			}
			other, a := run(t), run(t)
			require.NotEqual(t, other.data.Identifier, a.data.Identifier, "two instances")
			require.Equal(t, other.data.DepositData, a.data.DepositData, "one registration: the same deposit data")
			require.NotEqual(t, sharesDataOfResult(t, other.data), sharesDataOfResult(t, a.data), "fresh encryption")
			require.NotEqual(t, other.data.Proofs, a.data.Proofs, "fresh encryption")

			cases := []struct {
				name    string
				edit    func(rd *wire.ResultData)
				wantErr string // text of the operator's own error
			}{
				{name: "whole_output", edit: func(rd *wire.ResultData) {
					rd.DepositData, rd.KeysharesData, rd.Proofs = other.data.DepositData, other.data.KeysharesData, other.data.Proofs
				}, wantErr: "the shares data does not carry this operator's share"},
				{name: "keyshares", edit: func(rd *wire.ResultData) { rd.KeysharesData = other.data.KeysharesData },
					wantErr: "proofs encrypted share doesnt match"},
				{name: "proofs", edit: func(rd *wire.ResultData) { rd.Proofs = other.data.Proofs },
					wantErr: "proofs encrypted share doesnt match"},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					rd := cloneResultData(t, a.data)
					c.edit(rd)
					body := signResult(t, clnt.PrivateKey, rd)
					st := &wire.SignedTransport{}
					require.NoError(t, st.UnmarshalSSZ(body))
					// the operator's own error, with nothing stored
					scratch := t.TempDir()
					err := srv.Srv.State.SaveResultData(st, scratch)
					require.ErrorContains(t, err, c.wantErr)
					require.Equal(t, map[string]string{"./": "dir"}, snapshotDir(t, scratch))
					// what the initiator sees, with nothing stored
					before := snapshotDir(t, srv.Srv.OutputPath)
					_, errs := clnt.SendToAll(consts.API_RESULTS_URL, body, []*spec.Operator{{ID: x}})
					require.Len(t, errs, 1)
					require.ErrorContains(t, errs[x], "failed to write results")
					require.Equal(t, before, snapshotDir(t, srv.Srv.OutputPath), "nothing stored")
				})
			}
			// control: each instance still stores its own output
			for _, r := range []*sentResult{other, a} {
				before := snapshotDir(t, srv.Srv.OutputPath)
				_, errs := clnt.SendToAll(consts.API_RESULTS_URL, r.body, []*spec.Operator{{ID: x}})
				require.Empty(t, errs)
				stored := storedKeyshares(t, srv.Srv.OutputPath)
				require.Equal(t, string(r.data.KeysharesData)+"\n", stored[len(stored)-1].content)
				require.Len(t, newFiles(before, snapshotDir(t, srv.Srv.OutputPath)), 5)
			}
		})
	}
}
