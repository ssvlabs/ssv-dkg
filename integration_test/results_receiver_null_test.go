package integration_test

// A /results message whose files hold a null entry where the output has a value (the keyshares
// item, its data or payload, an operator, a proof or its inner proof, the deposit data) is refused
// like any other wrong file: the operator returns an error rather than failing on the null, stores
// nothing, and the initiator sees the same masked refusal.

import (
	"encoding/json"
	"strings"
	"testing"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/ssv-dkg/pkgs/consts"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// nullFirstObject replaces the first JSON object that follows marker in b with null.
func nullFirstObject(t *testing.T, b []byte, marker string) []byte {
	t.Helper()
	s := string(b)
	i := strings.Index(s, marker)
	require.GreaterOrEqual(t, i, 0, "marker %s", marker)
	start := i + len(marker)
	require.Equal(t, byte('{'), s[start])
	depth := 0
	for j := start; j < len(s); j++ {
		switch s[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return []byte(s[:start] + "null" + s[j+1:])
			}
		}
	}
	t.Fatalf("no end of the object after %s", marker)
	return nil
}

func TestResultsReceiverRefusesNullEntries(t *testing.T) {
	t.Parallel()
	ids := []uint64{11, 22, 33, 44}
	sk := newOwnerKey(t)
	e := newOutputEnv(t, ids, hoodiNode(), eth_crypto.PubkeyToAddress(sk.PublicKey))
	x := ids[1]
	srv := e.byID[x]
	clnt := e.newInitiator(t)
	sends := e.sendCounts()
	_, _, _, err := clnt.StartDKG(spec.NewID(), eth1Creds(e.withdraw), ids, testNetwork, e.owner, 9, outputAmount)
	require.NoError(t, err)
	got := e.sendsSince(sends)[x]
	require.Len(t, got, 1)
	a := decodeSentResult(t, x, got[0])

	edited := func(edit func(t *testing.T, rd *wire.ResultData)) []byte {
		rd := cloneResultData(t, a.data)
		edit(t, rd)
		return signResult(t, clnt.PrivateKey, rd)
	}
	send := func(t *testing.T, body []byte) error {
		t.Helper()
		_, errs := clnt.SendToAll(consts.API_RESULTS_URL, body, []*spec.Operator{{ID: x}})
		return errs[x]
	}
	// the masked refusal every wrong file gets
	reference := send(t, edited(func(t *testing.T, rd *wire.ResultData) {
		editKeyshares(t, rd, func(ks *wire.KeySharesCLI) { ks.Version = "v2.0.1" })
	}))
	require.ErrorContains(t, reference, "failed to write results")

	cases := []struct {
		name string
		edit func(t *testing.T, rd *wire.ResultData)
		// preExisting marks the null operator: the base fails on it in the JSON decode of the file,
		// as this version does; only the refusal and that nothing is stored are required.
		preExisting bool
	}{
		{"keyshares_item", func(t *testing.T, rd *wire.ResultData) {
			ks := &wire.KeySharesCLI{}
			require.NoError(t, json.Unmarshal(rd.KeysharesData, ks))
			ks.Shares[0] = nil
			rd.KeysharesData = mustJSON(t, ks)
		}, false},
		{"keyshares_data", func(t *testing.T, rd *wire.ResultData) {
			rd.KeysharesData = nullFirstObject(t, rd.KeysharesData, `"data":`)
		}, false},
		{"keyshares_payload", func(t *testing.T, rd *wire.ResultData) {
			rd.KeysharesData = nullFirstObject(t, rd.KeysharesData, `"payload":`)
		}, false},
		{"keyshares_operator", func(t *testing.T, rd *wire.ResultData) {
			rd.KeysharesData = nullFirstObject(t, rd.KeysharesData, `"operators":[`)
		}, true},
		{"proof", func(t *testing.T, rd *wire.ResultData) {
			var proofs []*wire.SignedProof
			require.NoError(t, json.Unmarshal(rd.Proofs, &proofs))
			proofs[1] = nil
			rd.Proofs = mustJSON(t, proofs)
		}, false},
		{"inner_proof", func(t *testing.T, rd *wire.ResultData) {
			rd.Proofs = nullFirstObject(t, rd.Proofs, `[{"proof":`)
		}, false},
		{"deposit_data", func(t *testing.T, rd *wire.ResultData) { rd.DepositData = []byte("null") }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := edited(c.edit)
			if c.preExisting {
				before := snapshotDir(t, srv.Srv.OutputPath)
				require.Error(t, send(t, body), "the result is refused")
				require.Equal(t, before, snapshotDir(t, srv.Srv.OutputPath), "nothing stored")
				return
			}
			st := &wire.SignedTransport{}
			require.NoError(t, st.UnmarshalSSZ(body))
			// the operator's own error, with nothing stored
			scratch := t.TempDir()
			var saveErr error
			require.NotPanics(t, func() { saveErr = srv.Srv.State.SaveResultData(st, scratch) }, "the null entry is refused, not dereferenced")
			require.Error(t, saveErr)
			require.Equal(t, map[string]string{"./": "dir"}, snapshotDir(t, scratch))
			// what the initiator sees, with nothing stored
			before := snapshotDir(t, srv.Srv.OutputPath)
			err := send(t, body)
			require.Error(t, err)
			require.Equal(t, reference.Error(), err.Error(), "the refusal is the masked one")
			require.Equal(t, before, snapshotDir(t, srv.Srv.OutputPath), "nothing stored")
		})
	}
	// control: the instance still stores its valid result
	before := snapshotDir(t, srv.Srv.OutputPath)
	require.NoError(t, send(t, a.body))
	require.NotEqual(t, before, snapshotDir(t, srv.Srv.OutputPath))
}
