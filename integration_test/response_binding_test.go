package integration_test

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// The initiator binds every operator response to the operator it sent the request to: the
// transport must be signed with that operator's own key, and a result must name that operator.
// A response signed with another participant's valid key, or a result signed by the right
// operator but naming another committee member, is refused before the results are checked, no
// output is returned and nothing is sent to /results. The refusal names the operator the
// request was sent to, never the operator the response claims to be.

// rewrite describes how a rebinding proxy alters one kind of message from its operator.
type rewrite struct {
	msgType wire.TransportType
	signer  *rsa.PrivateKey // re-signs the altered transport with this key
	claimID uint64          // when set, the result's OperatorID is changed to it
	otherID bool            // when set, the transport names another request
}

// rebindingProxy forwards to one operator. While armed it alters every message of the
// configured type that operator returns. It records the paths it is asked for.
type rebindingProxy struct {
	srv       *httptest.Server
	mu        sync.Mutex
	rw        *rewrite
	rewritten int
	paths     map[string]int
}

func newRebindingProxy(t *testing.T, target string) *rebindingProxy {
	t.Helper()
	p := &rebindingProxy{paths: map[string]int{}}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // forwards to a local test operator
	srv, err := test_utils.NewLocalHTTPSTestServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.paths[r.URL.Path]++
		p.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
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
			out = p.alter(t, out)
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
	}), operatorCert, operatorKey)
	require.NoError(t, err)
	p.srv = srv
	t.Cleanup(srv.Close)
	return p
}

func (p *rebindingProxy) arm(rw *rewrite) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rw = rw
}

func (p *rebindingProxy) counts() (rewritten, results int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rewritten, p.paths["/results"]
}

func (p *rebindingProxy) alterOne(t *testing.T, b []byte) ([]byte, bool) {
	st := &wire.SignedTransport{}
	if err := st.UnmarshalSSZ(b); err != nil || st.Message == nil || st.Message.Type != p.rw.msgType {
		return b, false
	}
	if p.rw.claimID != 0 {
		res := &spec.Result{}
		if err := res.UnmarshalSSZ(st.Message.Data); err != nil {
			t.Errorf("proxy: result does not decode: %v", err)
			return b, false
		}
		res.OperatorID = p.rw.claimID
		data, err := res.MarshalSSZ()
		if err != nil {
			t.Errorf("proxy: result does not encode: %v", err)
			return b, false
		}
		st.Message.Data = data
	}
	if p.rw.otherID {
		st.Message.Identifier[0] ^= 0xff
	}
	signed, err := st.Message.MarshalSSZ()
	if err != nil {
		t.Errorf("proxy: transport does not encode: %v", err)
		return b, false
	}
	sig, err := spec_crypto.SignRSA(p.rw.signer, signed)
	if err != nil {
		t.Errorf("proxy: sign: %v", err)
		return b, false
	}
	signer, err := spec_crypto.EncodeRSAPublicKey(&p.rw.signer.PublicKey)
	if err != nil {
		t.Errorf("proxy: encode key: %v", err)
		return b, false
	}
	st.Signature, st.Signer = sig, signer
	out, err := st.MarshalSSZ()
	if err != nil {
		t.Errorf("proxy: signed transport does not encode: %v", err)
		return b, false
	}
	return out, true
}

func (p *rebindingProxy) alter(t *testing.T, body []byte) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.rw == nil {
		return body
	}
	if out, ok := p.alterOne(t, body); ok {
		p.rewritten++
		return out
	}
	parts, err := utils.UnflattenResponseMsgs(body)
	if err != nil {
		return body
	}
	changed := false
	for i := range parts {
		if out, ok := p.alterOne(t, parts[i]); ok {
			parts[i] = out
			changed = true
			p.rewritten++
		}
	}
	if !changed {
		return body
	}
	return utils.FlattenReponseMsgs(parts)
}

func TestResponsesBoundToDestinationOperator(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	for _, n := range []int{4, 7} {
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			ids := all[:n]
			newIDs := all[1 : n+1]
			servers, ops := createOperatorsWithIDs(t, all[:n+1], testVersion, hoodiNode())
			t.Cleanup(func() {
				for _, srv := range servers {
					srv.HttpSrv.Close()
				}
			})
			// X is proxied; it is in the key generation and resign committees and in both
			// reshare committees. Y is another member of all of them.
			x, y := servers[1], servers[2]
			proxy := newRebindingProxy(t, x.HttpSrv.URL)
			ops[1].Addr = proxy.srv.URL
			clnt, err := initiator.New(ops, zap.L().Named("integration-tests"), testVersion, rootCert, false)
			require.NoError(t, err)
			sk, err := eth_crypto.GenerateKey()
			require.NoError(t, err)
			owner := eth_crypto.PubkeyToAddress(sk.PublicKey)
			withdraw := newEthAddress(t)
			amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)

			dd, _, proofs, err := clnt.StartDKG(spec.NewID(), eth1Creds(withdraw), ids, testNetwork, owner, 0, amount)
			require.NoError(t, err)
			require.NotNil(t, dd)
			specProofs := toSpecSignedProofs(proofs)

			nonce := uint64(0)
			// each ceremony returns whether it produced output
			ceremonies := map[string]func(t *testing.T) (bool, error){
				"init": func(t *testing.T) (bool, error) {
					dd, ks, ps, err := clnt.StartDKG(spec.NewID(), eth1Creds(withdraw), ids, testNetwork, owner, 0, amount)
					return dd != nil || ks != nil || ps != nil, err
				},
				"resign": func(t *testing.T) (bool, error) {
					nonce++
					msg, err := clnt.ConstructResignMessage(ids, specProofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(withdraw), owner, nonce, amount, specProofs)
					require.NoError(t, err)
					dd, ks, ps, err := executeResign(t, clnt, []*wire.ResignMessage{msg}, sk)
					return dd != nil || ks != nil || ps != nil, err
				},
				"reshare": func(t *testing.T) (bool, error) {
					nonce++
					msg, err := clnt.ConstructReshareMessage(ids, newIDs, specProofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(withdraw), owner, nonce, amount, specProofs)
					require.NoError(t, err)
					dd, ks, ps, err := executeReshare(t, clnt, []*wire.ReshareMessage{msg}, sk)
					return dd != nil || ks != nil || ps != nil, err
				},
			}

			cases := []struct {
				name      string
				ceremony  string
				rw        rewrite
				otherName uint64 // the operator the altered response claims to be
				want      string // the refusal; empty means the binding refusal
			}{
				{"init/result_names_other_operator", "init", rewrite{wire.OutputMessageType, x.PrivKey, y.ID, false}, y.ID, ""},
				{"init/result_signed_by_other_operator", "init", rewrite{wire.OutputMessageType, y.PrivKey, 0, false}, y.ID, ""},
				{"init/exchange_signed_by_other_operator", "init", rewrite{wire.ExchangeMessageType, y.PrivKey, 0, false}, y.ID, ""},
				{"init/deal_signed_by_other_operator", "init", rewrite{wire.KyberMessageType, y.PrivKey, 0, false}, y.ID, ""},
				{"init/result_for_other_request", "init", rewrite{wire.OutputMessageType, x.PrivKey, 0, true}, y.ID, fmt.Sprintf("incoming message has wrong ID, aborting... operator %d,", x.ID)},
				{"resign/result_names_other_operator", "resign", rewrite{wire.OutputMessageType, x.PrivKey, y.ID, false}, y.ID, ""},
				{"resign/result_signed_by_other_operator", "resign", rewrite{wire.OutputMessageType, y.PrivKey, 0, false}, y.ID, ""},
				{"reshare/result_names_other_operator", "reshare", rewrite{wire.OutputMessageType, x.PrivKey, y.ID, false}, y.ID, ""},
				{"reshare/result_signed_by_other_operator", "reshare", rewrite{wire.OutputMessageType, y.PrivKey, 0, false}, y.ID, ""},
				{"reshare/exchange_signed_by_other_operator", "reshare", rewrite{wire.ReshareExchangeMessageType, y.PrivKey, 0, false}, y.ID, ""},
				{"reshare/deal_signed_by_other_operator", "reshare", rewrite{wire.ReshareKyberMessageType, y.PrivKey, 0, false}, y.ID, ""},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					run := ceremonies[tc.ceremony]
					out, err := run(t)
					require.NoError(t, err, "control before")
					require.True(t, out, "control before")

					rewrittenBefore, resultsBefore := proxy.counts()
					rw := tc.rw
					proxy.arm(&rw)
					out, err = run(t)
					proxy.arm(nil)
					rewritten, results := proxy.counts()
					require.Greater(t, rewritten, rewrittenBefore, "the proxy altered a response")
					require.Error(t, err)
					want := tc.want
					if want == "" {
						want = fmt.Sprintf("operator %d: response is not bound to the operator it was sent to", x.ID)
					}
					require.ErrorContains(t, err, want)
					require.NotContains(t, err.Error(), fmt.Sprintf("operator %d", tc.otherName), "the refusal must not name the claimed operator")
					require.NotContains(t, err.Error(), "the result for operator", "refused before the results are checked")
					require.False(t, out, "no output")
					require.Equal(t, resultsBefore, results, "nothing sent to /results")

					out, err = run(t)
					require.NoError(t, err, "control after")
					require.True(t, out, "control after")
				})
			}
		})
	}
}
