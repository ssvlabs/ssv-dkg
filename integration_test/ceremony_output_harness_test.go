package integration_test

// Test harness for the ceremony output checks: every operator sits behind a forwarding spy that
// records every request it receives, can make its operator look offline and can alter the results
// its operator returns. The spies count what the initiator sends; the operators, the initiator and
// the checks themselves are the real ones.

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
	cli_utils "github.com/ssvlabs/ssv-dkg/cli/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/consts"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// outputSeed fixes every choice these tests make at random: operator picks, event order and nonces.
const outputSeed = int64(65537)

// spyProxy forwards every request to one operator and records the request bodies by path.
type spyProxy struct {
	id      uint64
	target  string
	srv     *httptest.Server
	mu      sync.Mutex
	bodies  map[string][][]byte
	down    bool
	alter   func(t *testing.T, body []byte) ([]byte, int)
	altered int
}

func newSpyProxy(t *testing.T, id uint64, target string) *spyProxy {
	t.Helper()
	p := &spyProxy{id: id, target: target, bodies: map[string][][]byte{}}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // forwards to a local test operator
	srv, err := test_utils.NewLocalHTTPSTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.bodies[r.URL.Path] = append(p.bodies[r.URL.Path], body)
		down := p.down
		p.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		req, err := http.NewRequest(r.Method, target+r.URL.Path, bytes.NewReader(body))
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusOK {
			p.mu.Lock()
			if p.alter != nil {
				var n int
				out, n = p.alter(t, out)
				p.altered += n
			}
			p.mu.Unlock()
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
	}), operatorCert, operatorKey)
	require.NoError(t, err)
	p.srv = srv
	t.Cleanup(srv.Close)
	return p
}

func (p *spyProxy) setDown(down bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
}

func (p *spyProxy) setAlter(f func(t *testing.T, body []byte) ([]byte, int)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.alter = f
}

func (p *spyProxy) alteredCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.altered
}

// resultBodies returns the bodies of every /results request this operator received.
func (p *spyProxy) resultBodies() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.bodies["/"+consts.API_RESULTS_URL]...)
}

// resultRewriter alters the results an operator returns: pick chooses, by its position in one
// response, each result to alter; change alters it; the transport is signed again with the
// operator's own key, so the response stays bound to that operator.
func resultRewriter(key *rsa.PrivateKey, pick func(position int) bool, change func(t *testing.T, r *spec.Result)) func(t *testing.T, body []byte) ([]byte, int) {
	one := func(t *testing.T, b []byte, position *int) ([]byte, bool) {
		st := &wire.SignedTransport{}
		if err := st.UnmarshalSSZ(b); err != nil || st.Message == nil || st.Message.Type != wire.OutputMessageType {
			return b, false
		}
		k := *position
		*position++
		if !pick(k) {
			return b, false
		}
		res := &spec.Result{}
		if err := res.UnmarshalSSZ(st.Message.Data); err != nil {
			t.Errorf("spy: result does not decode: %v", err)
			return b, false
		}
		change(t, res)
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
		sig, err := spec_crypto.SignRSA(key, signed)
		if err != nil {
			t.Errorf("spy: sign: %v", err)
			return b, false
		}
		st.Signature = sig
		out, err := st.MarshalSSZ()
		if err != nil {
			t.Errorf("spy: signed transport does not encode: %v", err)
			return b, false
		}
		return out, true
	}
	return func(t *testing.T, body []byte) ([]byte, int) {
		position := 0
		if out, ok := one(t, body, &position); ok {
			return out, 1
		}
		if position > 0 {
			return body, 0
		}
		parts, err := utils.UnflattenResponseMsgs(body)
		if err != nil {
			return body, 0
		}
		n := 0
		for i := range parts {
			if out, ok := one(t, parts[i], &position); ok {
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

// outputEnv is a set of real operators, each behind a spy, and an initiator that reaches them
// through the spies.
type outputEnv struct {
	servers  []*test_utils.TestOperator
	byID     map[uint64]*test_utils.TestOperator
	proxies  map[uint64]*spyProxy
	ops      wire.OperatorsCLI
	clnt     *initiator.Initiator
	owner    common.Address
	withdraw common.Address
}

func newOutputEnvWith(t *testing.T, servers []*test_utils.TestOperator, owner common.Address) *outputEnv {
	t.Helper()
	e := &outputEnv{servers: servers, byID: map[uint64]*test_utils.TestOperator{}, proxies: map[uint64]*spyProxy{}, owner: owner, withdraw: newEthAddress(t)}
	for _, s := range servers {
		p := newSpyProxy(t, s.ID, s.HttpSrv.URL)
		e.byID[s.ID] = s
		e.proxies[s.ID] = p
		e.ops = append(e.ops, wire.OperatorCLI{Addr: p.srv.URL, ID: s.ID, PubKey: &s.PrivKey.PublicKey})
	}
	t.Cleanup(func() {
		for _, s := range servers {
			s.HttpSrv.Close()
		}
	})
	e.clnt = e.newInitiator(t)
	return e
}

// newOutputEnv starts operators with fresh keys for ids on a Hoodi node whose owners are
// externally owned accounts.
func newOutputEnv(t *testing.T, ids []uint64, node *stubs.Client, owner common.Address) *outputEnv {
	t.Helper()
	servers, _ := createOperatorsWithIDs(t, ids, testVersion, node)
	return newOutputEnvWith(t, servers, owner)
}

// newFixtureOutputEnv starts the operators whose keys made the released ceremonies under
// stubs/bulk.
func newFixtureOutputEnv(t *testing.T, node *stubs.Client, owner common.Address) *outputEnv {
	t.Helper()
	servers, _ := createOperatorsFromExamplesFolder(t, testVersion, node)
	e := newOutputEnvWith(t, servers, owner)
	e.withdraw = common.HexToAddress("0x81592c3de184a3e2c0dcb5a261bc107bfa91f494")
	return e
}

func (e *outputEnv) newInitiator(t *testing.T) *initiator.Initiator {
	t.Helper()
	clnt, err := initiator.New(e.ops.Clone(), zap.L().Named("integration-tests"), testVersion, rootCert, false)
	require.NoError(t, err)
	return clnt
}

func (e *outputEnv) specOps(t *testing.T, ids []uint64) []*spec.Operator {
	t.Helper()
	ops, err := initiator.ValidatedOperatorData(ids, e.ops)
	require.NoError(t, err)
	return ops
}

// sendCounts returns how many /results requests each operator received.
func (e *outputEnv) sendCounts() map[uint64]int {
	out := map[uint64]int{}
	for id, p := range e.proxies {
		out[id] = len(p.resultBodies())
	}
	return out
}

// sends returns every /results request received since before, by operator.
func (e *outputEnv) sendsSince(before map[uint64]int) map[uint64][][]byte {
	out := map[uint64][][]byte{}
	for id, p := range e.proxies {
		b := p.resultBodies()
		if len(b) > before[id] {
			out[id] = b[before[id]:]
		}
	}
	return out
}

// snapshot returns the content hash of every file every operator stored.
func (e *outputEnv) snapshot(t *testing.T) map[uint64]map[string]string {
	t.Helper()
	out := map[uint64]map[string]string{}
	for id, s := range e.byID {
		out[id] = snapshotDir(t, s.Srv.OutputPath)
	}
	return out
}

func snapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel+"/"] = "dir"
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // path walked inside the test's own output directory
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	require.NoError(t, err)
	return out
}

// newFiles returns the files in after that are not in before, sorted.
func newFiles(before, after map[string]string) []string {
	var out []string
	for p := range after {
		if _, ok := before[p]; !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// requireNothingStored checks that no operator stored or changed a file since before.
func (e *outputEnv) requireNothingStored(t *testing.T, before map[uint64]map[string]string) {
	t.Helper()
	require.Equal(t, before, e.snapshot(t), "no operator may store anything")
}

// sentResult is one decoded /results request.
type sentResult struct {
	operatorID uint64
	body       []byte
	transport  *wire.SignedTransport
	data       *wire.ResultData
}

func decodeSentResult(t *testing.T, operatorID uint64, body []byte) *sentResult {
	t.Helper()
	st := &wire.SignedTransport{}
	require.NoError(t, st.UnmarshalSSZ(body))
	require.Equal(t, wire.ResultMessageType, st.Message.Type)
	rd := &wire.ResultData{}
	require.NoError(t, rd.UnmarshalSSZ(st.Message.Data))
	return &sentResult{operatorID: operatorID, body: body, transport: st, data: rd}
}

// validatorOutput is what one validator of a ceremony produced, as the initiator returned it.
type validatorOutput struct {
	nonce     uint64
	deposit   *wire.DepositDataCLI
	keyshares *wire.KeySharesCLI
	proofs    []*wire.SignedProof
}

func (v *validatorOutput) validatorPK(t *testing.T) []byte {
	t.Helper()
	pk, err := hex.DecodeString(v.deposit.PubKey)
	require.NoError(t, err)
	return pk
}

func (v *validatorOutput) sharesData(t *testing.T) []byte {
	t.Helper()
	require.Len(t, v.keyshares.Shares, 1)
	s := v.keyshares.Shares[0].Payload.SharesData
	require.True(t, strings.HasPrefix(s, "0x"))
	b, err := hex.DecodeString(s[2:])
	require.NoError(t, err)
	return b
}

// expectedOutput is what a ceremony must produce, recorded from the test's own inputs.
type expectedOutput struct {
	network   crypto.Network
	owner     common.Address
	withdraw  common.Address
	committee []*spec.Operator // the operators that hold the shares, ascending
	nonces    []uint64         // one per validator, in order
	validator [][]byte         // expected validator keys (resign and reshare), nil for init
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// requireVerifiedOutput checks the returned output of every validator: version, deployment,
// ascending operators, the exact length, n share proofs in operator order, each one verified on
// its own, and the full file check.
func requireVerifiedOutput(t *testing.T, want *expectedOutput, out []*validatorOutput) {
	t.Helper()
	require.Len(t, out, len(want.nonces))
	n := len(want.committee)
	ids := make([]uint64, n)
	for i, op := range want.committee {
		ids[i] = op.ID
	}
	for i, v := range out {
		require.Equal(t, want.nonces[i], v.nonce)
		ks := v.keyshares
		require.Equal(t, "v2.0.0", ks.Version, "validator %d", i)
		require.Len(t, ks.Shares, 1)
		item := ks.Shares[0]
		require.NotNil(t, item.ShareData.ChainID)
		require.NotNil(t, item.ShareData.ContractAddress)
		require.Equal(t, want.network.ChainID, *item.ShareData.ChainID)
		require.Equal(t, want.network.ContractAddress, *item.ShareData.ContractAddress)
		raw := string(mustJSON(t, ks))
		require.Contains(t, raw, fmt.Sprintf(`"chainId":%d,"contractAddress":"%s"`, want.network.ChainID, want.network.ContractAddress.Hex()), "chainId is a number and contractAddress EIP-55 text")
		require.Equal(t, want.owner.Hex(), item.ShareData.OwnerAddress)
		require.Equal(t, want.nonces[i], item.ShareData.OwnerNonce)
		require.Equal(t, ids, item.Payload.OperatorIDs, "operator IDs ascending")
		require.Len(t, item.ShareData.Operators, n)
		for j, op := range item.ShareData.Operators {
			require.Equal(t, want.committee[j].ID, op.ID)
			require.Equal(t, want.committee[j].PubKey, op.PubKey)
		}
		pk := v.validatorPK(t)
		if want.validator != nil {
			require.Equal(t, want.validator[i], pk, "validator %d keeps its key", i)
		}
		sd := v.sharesData(t)
		require.Len(t, sd, 96+400*n, "exactly 96 + 400n bytes")
		parts, err := spec_crypto.ParseSharePoPSharesData(sd, n)
		require.NoError(t, err)
		require.Len(t, parts.Proofs, n, "n share proofs")
		reg := spec_crypto.SharePoPRegistration{ChainID: want.network.ChainID, Contract: want.network.ContractAddress, Owner: want.owner, Nonce: want.nonces[i], ValidatorPubKey: pk}
		require.Len(t, v.proofs, n)
		for j := 0; j < n; j++ {
			require.NoError(t, spec_crypto.VerifySharePoP(parts.SharePubKeys[j], reg, ids[j], parts.EncryptedShares[j], parts.Proofs[j]), "share proof %d of operator %d", j, ids[j])
			require.Equal(t, parts.SharePubKeys[j], v.proofs[j].Proof.SharePubKey, "proofs.json in operator order")
			require.Equal(t, parts.EncryptedShares[j], v.proofs[j].Proof.EncryptedShare, "proofs.json in operator order")
			require.Equal(t, pk, v.proofs[j].Proof.ValidatorPubKey)
		}
		// σ signs the owner and the nonce modulo 2^16, as a node checks it.
		require.NoError(t, crypto.VerifyOwnerNonceSignature(parts.Signature, want.owner, pk, want.nonces[i]))
		require.NoError(t, spec_crypto.VerifySharePoPSharesData(sd, ids, reg))
		require.NoError(t, crypto.ValidateSharePoPKeysharesCLI(ks, want.committee, want.owner, want.nonces[i], hex.EncodeToString(pk), want.network))
		require.NoError(t, validator.ValidateSharePoPResults([]*wire.DepositDataCLI{v.deposit}, ks, [][]*wire.SignedProof{v.proofs}, 1, want.owner, want.nonces[i], want.withdraw, want.network))
	}
}

// requireOutputCopies checks that every copy of the output carries exactly the verified bytes: the
// returned objects, what was sent to /results, what each operator stored, and what the result
// writer stores and aggregates. sendsBefore and before are taken before the ceremony.
func requireOutputCopies(t *testing.T, e *outputEnv, want *expectedOutput, out []*validatorOutput, sendsBefore map[uint64]int, before map[uint64]map[string]string) {
	t.Helper()
	requireVerifiedOutput(t, want, out)
	sends := e.sendsSince(sendsBefore)
	after := e.snapshot(t)
	committee := map[uint64]bool{}
	for _, op := range want.committee {
		committee[op.ID] = true
	}
	for id := range sends {
		require.True(t, committee[id], "operator %d outside the committee received results", id)
	}
	for _, op := range want.committee {
		require.Len(t, sends[op.ID], len(out), "operator %d receives one /results request per validator", op.ID)
	}
	for i, v := range out {
		ksBytes, depBytes, proofsBytes := mustJSON(t, v.keyshares), mustJSON(t, v.deposit), mustJSON(t, v.proofs)
		// transmitted: every committee operator gets the same bytes, which are the returned ones
		var sent []*sentResult
		for _, op := range want.committee {
			var found *sentResult
			for _, body := range sends[op.ID] {
				sr := decodeSentResult(t, op.ID, body)
				if bytes.Contains(sr.data.KeysharesData, []byte(v.keyshares.Shares[0].Payload.PublicKey)) {
					require.Nil(t, found, "operator %d got validator %d twice", op.ID, i)
					found = sr
				}
			}
			require.NotNil(t, found, "operator %d got no results for validator %d", op.ID, i)
			sent = append(sent, found)
		}
		for _, sr := range sent {
			require.Equal(t, ksBytes, sr.data.KeysharesData, "transmitted keyshares are the returned bytes")
			require.Equal(t, depBytes, sr.data.DepositData, "transmitted deposit data is the returned bytes")
			require.Equal(t, proofsBytes, sr.data.Proofs, "transmitted proofs are the returned bytes")
			require.Equal(t, sent[0].data.Identifier, sr.data.Identifier)
			require.Equal(t, want.committee, sr.data.Operators)
			require.LessOrEqual(t, len(sr.data.KeysharesData), 32768)
			require.LessOrEqual(t, len(sr.data.Proofs), 32768)
			var decoded wire.KeySharesCLI
			require.NoError(t, json.Unmarshal(sr.data.KeysharesData, &decoded))
			require.Equal(t, v.keyshares.Shares[0].Payload.SharesData, decoded.Shares[0].Payload.SharesData)
		}
		// stored: each committee operator wrote exactly the transmitted bytes
		for _, op := range want.committee {
			s := e.byID[op.ID]
			files := newFiles(before[op.ID], after[op.ID])
			var ksPath string
			for _, f := range files {
				if strings.HasSuffix(f, "/keyshares.json") && strings.Contains(f, fmt.Sprintf("/%06d-0x%s/", v.nonce, v.deposit.PubKey)) {
					require.Empty(t, ksPath, "operator %d stored validator %d twice", op.ID, i)
					ksPath = f
				}
			}
			require.NotEmpty(t, ksPath, "operator %d stored no keyshares for validator %d: %v", op.ID, i, files)
			dir := filepath.Join(s.Srv.OutputPath, filepath.Dir(ksPath))
			requireFileBytes(t, filepath.Join(dir, "keyshares.json"), append(append([]byte(nil), ksBytes...), '\n'))
			requireFileBytes(t, filepath.Join(dir, "deposit_data.json"), []byte("["+string(depBytes)+"]\n"))
			requireFileBytes(t, filepath.Join(dir, "proofs.json"), append(append([]byte(nil), proofsBytes...), '\n'))
			require.NoError(t, validator.ValidateResultsDir(filepath.Dir(dir), 1, want.owner, v.nonce, want.withdraw))
		}
	}
	// aggregated and stored by the result writer, as the command line does
	requireWrittenCopies(t, want, out)
}

func requireFileBytes(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path) //nolint:gosec // test-only path from trusted caller
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), path)
}

// requireWrittenCopies writes the output with the result writer and checks every stored and
// aggregated copy against the returned bytes.
func requireWrittenCopies(t *testing.T, want *expectedOutput, out []*validatorOutput) {
	t.Helper()
	var dds []*wire.DepositDataCLI
	var kss []*wire.KeySharesCLI
	var proofs [][]*wire.SignedProof
	for _, v := range out {
		dds = append(dds, v.deposit)
		kss = append(kss, v.keyshares)
		proofs = append(proofs, v.proofs)
	}
	agg, err := initiator.GenerateAggregatesKeyshares(append([]*wire.KeySharesCLI(nil), kss...))
	require.NoError(t, err)
	require.Equal(t, "v2.0.0", agg.Version)
	require.Len(t, agg.Shares, len(out))
	for i, v := range out {
		require.Equal(t, string(mustJSON(t, v.keyshares.Shares[0])), string(mustJSON(t, agg.Shares[i])), "aggregated item %d is the returned item", i)
	}
	dir := t.TempDir()
	require.NoError(t, cli_utils.WriteResults(zap.NewNop(), append([]*wire.DepositDataCLI(nil), dds...), append([]*wire.KeySharesCLI(nil), kss...),
		append([][]*wire.SignedProof(nil), proofs...), false, len(out), want.owner, want.nonces[0], want.withdraw, dir))
	ceremonies, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, ceremonies, 1)
	cdir := filepath.Join(dir, ceremonies[0].Name())
	for _, v := range out {
		vdir := filepath.Join(cdir, fmt.Sprintf("%06d-0x%s", v.nonce, v.deposit.PubKey))
		requireFileBytes(t, filepath.Join(vdir, "keyshares.json"), append(mustJSON(t, v.keyshares), '\n'))
		requireFileBytes(t, filepath.Join(vdir, "deposit_data.json"), []byte("["+string(mustJSON(t, v.deposit))+"]\n"))
		requireFileBytes(t, filepath.Join(vdir, "proofs.json"), append(mustJSON(t, v.proofs), '\n'))
	}
	if len(out) > 1 {
		b, err := os.ReadFile(filepath.Join(cdir, "keyshares.json")) //nolint:gosec // file the test's own ceremony wrote
		require.NoError(t, err)
		var stored wire.KeySharesCLI
		require.NoError(t, json.Unmarshal(b, &stored))
		require.Equal(t, "v2.0.0", stored.Version)
		require.Len(t, stored.Shares, len(out))
		for i, v := range out {
			require.Equal(t, string(mustJSON(t, v.keyshares.Shares[0])), string(mustJSON(t, stored.Shares[i])), "stored aggregate item %d is the returned item", i)
		}
	}
	require.NoError(t, validator.ValidateResultsDir(cdir, len(out), want.owner, want.nonces[0], want.withdraw))
}

func outputsOf(nonces []uint64, dds []*wire.DepositDataCLI, kss []*wire.KeySharesCLI, proofs [][]*wire.SignedProof) []*validatorOutput {
	out := make([]*validatorOutput, len(dds))
	for i := range dds {
		out[i] = &validatorOutput{nonce: nonces[i], deposit: dds[i], keyshares: kss[i], proofs: proofs[i]}
	}
	return out
}

func consecutive(from uint64, count int) []uint64 {
	out := make([]uint64, count)
	for i := range out {
		out[i] = from + uint64(i) //nolint:gosec // small count
	}
	return out
}

// reshareCommittees returns the old and new committees of a reshare whose output has n operators.
// A ceremony holds at most 13 operators in all, so the reshare to 13 starts from 10 of them.
func reshareCommittees(all []uint64, n int) (oldIDs, newIDs []uint64) {
	if n == 13 {
		return all[:10], all[:13]
	}
	return all[:n], all[1 : n+1]
}
