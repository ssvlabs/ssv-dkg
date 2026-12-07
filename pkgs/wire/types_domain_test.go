package wire_test

// Tests of the request messages that carry the deployment: the chain ID and the SSV contract
// follow Amount in Init, Resign and Reshare, the owner signs the hash of the messages
// including them, and the request JSON keeps them.
//
// The expected hashes are the published examples of the dkg-spec README for the SSV
// Glamsterdam fork messages: the fixture committees and RSA-signed ceremony proofs of
// dkg-spec/testing/fixtures, an owner derived from a fixed test key, Hoodi, withdrawal
// credentials 0x01 ‖ 11 zero bytes ‖ owner and 32 ETH.

import (
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	eth_crypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/dkg-spec/testing/fixtures"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

var (
	exHoodiFork      = [4]byte{0x10, 0x00, 0x09, 0x10}
	exHoodiChain     = uint64(560048)
	exHoodiContract  = [20]byte(common.HexToAddress("0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"))
	exStageContract  = [20]byte(common.HexToAddress("0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8"))
	exPrintedOwner   = common.HexToAddress("0x9732188A963470668C5c2DA5F889F44394a2Ad95")
	exAmount         = uint64(32000000000)
	domainTestsSeed  = int64(65537)
	exResignExample  = "98c17341aa2f38da6895429bf1cd5b15bcdc9d621fb66632de81062b33b18d4f38941218d01d50580bde0329c7b30f0e" + "10000910" + "78000000" + "9732188a963470668c5c2da5f889f44394a2ad95" + "0100000000000000" + "0040597307000000" + "b08b080000000000" + "58410bef803ecd7e63b23664c586a6db72daf59c" + "0100000000000000000000009732188a963470668c5c2da5f889f44394a2ad95"
	exFixtureProofs4 = []spec.SignedProof{fixtures.TestOperator1Proof4Operators, fixtures.TestOperator2Proof4Operators, fixtures.TestOperator3Proof4Operators, fixtures.TestOperator4Proof4Operators}
	exFixtureProofs7 = []spec.SignedProof{fixtures.TestOperator1Proof7Operators, fixtures.TestOperator2Proof7Operators, fixtures.TestOperator3Proof7Operators, fixtures.TestOperator4Proof7Operators, fixtures.TestOperator5Proof7Operators, fixtures.TestOperator6Proof7Operators, fixtures.TestOperator7Proof7Operators}
)

func exOwner(t *testing.T) common.Address {
	t.Helper()
	k, err := eth_crypto.ToECDSA(eth_crypto.Keccak256([]byte("dkg-spec wire test owner")))
	require.NoError(t, err)
	owner := eth_crypto.PubkeyToAddress(k.PublicKey)
	require.Equal(t, exPrintedOwner, owner)
	return owner
}

func exWithdrawal(owner common.Address) []byte {
	return append(append([]byte{0x01}, make([]byte, 11)...), owner[:]...)
}

func exProofs(n int) []*spec.SignedProof {
	src := map[int][]spec.SignedProof{4: exFixtureProofs4, 7: exFixtureProofs7}[n]
	out := make([]*spec.SignedProof, len(src))
	for i := range src {
		p := src[i]
		out[i] = &p
	}
	return out
}

func exResign(t *testing.T, n int, nonce uint64) *wire.ResignMessage {
	owner := exOwner(t)
	proofs := exProofs(n)
	return &wire.ResignMessage{
		Operators: fixtures.GenerateOperators(n),
		Resign: &spec.Resign{
			ValidatorPubKey:       proofs[0].Proof.ValidatorPubKey,
			Fork:                  exHoodiFork,
			WithdrawalCredentials: exWithdrawal(owner),
			Owner:                 owner,
			Nonce:                 nonce,
			Amount:                exAmount,
			ChainID:               exHoodiChain,
			ContractAddress:       exHoodiContract,
		},
		Proofs: proofs,
	}
}

func exReshare(t *testing.T, n int, nonce uint64, newOps []*spec.Operator, threshold uint64) *wire.ReshareMessage {
	owner := exOwner(t)
	proofs := exProofs(n)
	return &wire.ReshareMessage{
		Reshare: &spec.Reshare{
			ValidatorPubKey:       proofs[0].Proof.ValidatorPubKey,
			OldOperators:          fixtures.GenerateOperators(n),
			NewOperators:          newOps,
			OldT:                  threshold,
			NewT:                  threshold,
			Fork:                  exHoodiFork,
			WithdrawalCredentials: exWithdrawal(owner),
			Owner:                 owner,
			Nonce:                 nonce,
			Amount:                exAmount,
			ChainID:               exHoodiChain,
			ContractAddress:       exHoodiContract,
		},
		Proofs: proofs,
	}
}

type ownerHashExample struct {
	name            string
	resigns         []*wire.ResignMessage
	reshares        []*wire.ReshareMessage
	printed, digest string
	setDomain       func(chainID uint64, contract [20]byte)
	messagesForHash func() interface{}
}

func ownerHashExamples(t *testing.T) []*ownerHashExample {
	t.Helper()
	exs := []*ownerHashExample{
		{name: "resign_single", resigns: []*wire.ResignMessage{exResign(t, 4, 1)},
			printed: "f914eafbec3590dc71bf95eaa4f8030224b804d280dd05c532501ec1685b072b",
			digest:  "358a04ebbadc4667543317075f241a5ba1daeceaecf3b622fcc847d2cc2bc757"},
		{name: "resign_bulk", resigns: []*wire.ResignMessage{exResign(t, 4, 65535), exResign(t, 7, 65536)},
			printed: "d3d61c0c665c31a52998cff71cbc66802d391938745ba19fde4b34e4b7553a42",
			digest:  "20c97ea196532ea7e75965b6bfd9d2212c001cea379a2a439eb323b2e92e583b"},
		{name: "reshare_single", reshares: []*wire.ReshareMessage{exReshare(t, 4, 1, fixtures.GenerateOperators(10)[4:8], 3)},
			printed: "ad8d56a1f2e715363e5956cb66e27a5336352c81530a58b2077e2d0ff78efa35",
			digest:  "78700416eb44a60196850d3801b96ae38395ce6faba5ef62ea49a21823b1f62d"},
		{name: "reshare_bulk", reshares: []*wire.ReshareMessage{
			exReshare(t, 4, 65535, fixtures.GenerateOperators(10)[4:8], 3),
			exReshare(t, 7, 65536, fixtures.GenerateOperators(13)[6:13], 5),
		},
			printed: "11e0fb6e489006000563794b6dfa1e871d65e63362d2aae854560b6dda7b8b60",
			digest:  "2f8c70dfff129f770915c43d40f8c3fcce453b8875b14240c9cb0a1dc771bef4"},
	}
	for _, e := range exs {
		e := e
		e.setDomain = func(chainID uint64, contract [20]byte) {
			for _, m := range e.resigns {
				m.Resign.ChainID, m.Resign.ContractAddress = chainID, contract
			}
			for _, m := range e.reshares {
				m.Reshare.ChainID, m.Reshare.ContractAddress = chainID, contract
			}
		}
		e.messagesForHash = func() interface{} {
			if e.resigns != nil {
				return e.resigns
			}
			return e.reshares
		}
	}
	return exs
}

// The hash generate-resign-msg and generate-reshare-msg print, and the digest the owner signs,
// equal the published examples; the same messages for another deployment hash differently.
func TestOwnerHashExamples(t *testing.T) {
	for _, e := range ownerHashExamples(t) {
		t.Run(e.name, func(t *testing.T) {
			printed, err := utils.GetMessageString(e.messagesForHash())
			require.NoError(t, err)
			require.Equal(t, e.printed, printed)
			digest, err := utils.GetMessageHash(e.messagesForHash())
			require.NoError(t, err)
			require.Equal(t, e.digest, hex.EncodeToString(digest[:]))

			for _, other := range []struct {
				chainID  uint64
				contract [20]byte
			}{{exHoodiChain, exStageContract}, {1, exHoodiContract}, {0, [20]byte{}}} {
				e.setDomain(other.chainID, other.contract)
				p, err := utils.GetMessageString(e.messagesForHash())
				require.NoError(t, err)
				require.NotEqual(t, e.printed, p)
			}
			e.setDomain(exHoodiChain, exHoodiContract)
			p, err := utils.GetMessageString(e.messagesForHash())
			require.NoError(t, err)
			require.Equal(t, e.printed, p, "control after")
		})
	}
}

// The Resign of the resign_single example encodes to the published 152 bytes.
func TestResignExampleBytes(t *testing.T) {
	got, err := exResign(t, 4, 1).Resign.MarshalSSZ()
	require.NoError(t, err)
	require.Len(t, got, 152)
	require.Equal(t, exResignExample, hex.EncodeToString(got))
}

// The wire request messages encode and hash exactly as the dkg-spec messages with the same
// fields, for the examples and for seeded chain IDs and contracts.
func TestWireMessagesMatchSpec(t *testing.T) {
	rng := rand.New(rand.NewSource(domainTestsSeed)) //nolint:gosec // fixed seed
	for _, e := range ownerHashExamples(t) {
		t.Run(e.name, func(t *testing.T) {
			for i := 0; i < 8; i++ {
				if i > 0 {
					var c [20]byte
					_, _ = rng.Read(c[:])
					e.setDomain(rng.Uint64(), c)
				}
				for _, m := range e.resigns {
					w, err := m.MarshalSSZ()
					require.NoError(t, err)
					s := &spec.ResignMessage{Operators: m.Operators, Resign: m.Resign, Proofs: m.Proofs}
					sb, err := s.MarshalSSZ()
					require.NoError(t, err)
					require.Equal(t, sb, w)
					wr, err := m.HashTreeRoot()
					require.NoError(t, err)
					sr, err := s.HashTreeRoot()
					require.NoError(t, err)
					require.Equal(t, sr, wr)
					back := &wire.ResignMessage{}
					require.NoError(t, back.UnmarshalSSZ(w))
					require.Equal(t, m.Resign.ChainID, back.Resign.ChainID)
					require.Equal(t, m.Resign.ContractAddress, back.Resign.ContractAddress)
				}
				for _, m := range e.reshares {
					w, err := m.MarshalSSZ()
					require.NoError(t, err)
					s := &spec.ReshareMessage{Reshare: m.Reshare, Proofs: m.Proofs}
					sb, err := s.MarshalSSZ()
					require.NoError(t, err)
					require.Equal(t, sb, w)
					wr, err := m.HashTreeRoot()
					require.NoError(t, err)
					sr, err := s.HashTreeRoot()
					require.NoError(t, err)
					require.Equal(t, sr, wr)
					back := &wire.ReshareMessage{}
					require.NoError(t, back.UnmarshalSSZ(w))
					require.Equal(t, m.Reshare.ChainID, back.Reshare.ChainID)
					require.Equal(t, m.Reshare.ContractAddress, back.Reshare.ContractAddress)
				}
			}
		})
	}
}

// The request JSON carries the chain ID as a number and the contract as hex, like the owner,
// and a round trip keeps both.
func TestRequestJSONKeepsDeployment(t *testing.T) {
	cases := []struct {
		name     string
		chainID  uint64
		contract [20]byte
	}{
		{"hoodi", exHoodiChain, exHoodiContract},
		{"hoodi-stage", exHoodiChain, exStageContract},
		{"max", ^uint64(0), [20]byte{0xff, 0x01}},
	}
	for _, tc := range cases {
		t.Run("resign/"+tc.name, func(t *testing.T) {
			r := exResign(t, 4, 3).Resign
			r.ChainID, r.ContractAddress = tc.chainID, tc.contract
			b, err := json.Marshal(wire.NewResignFromSpec(r))
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(b, &fields))
			require.Equal(t, jsonUint(tc.chainID), string(fields["chainId"]))
			require.Equal(t, `"`+hex.EncodeToString(tc.contract[:])+`"`, strings.ToLower(string(fields["contractAddress"])))
			back := &wire.Resign{}
			require.NoError(t, json.Unmarshal(b, back))
			require.Equal(t, tc.chainID, back.ToSpecResign().ChainID)
			require.Equal(t, tc.contract, back.ToSpecResign().ContractAddress)
			require.Equal(t, r.Owner, back.ToSpecResign().Owner)
		})
		t.Run("reshare/"+tc.name, func(t *testing.T) {
			r := exReshare(t, 4, 3, fixtures.GenerateOperators(10)[4:8], 3).Reshare
			r.ChainID, r.ContractAddress = tc.chainID, tc.contract
			b, err := json.Marshal(wire.NewReshareFromSpec(r))
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(b, &fields))
			require.Equal(t, jsonUint(tc.chainID), string(fields["chainId"]))
			require.Equal(t, `"`+hex.EncodeToString(tc.contract[:])+`"`, strings.ToLower(string(fields["contractAddress"])))
			back := &wire.Reshare{}
			require.NoError(t, json.Unmarshal(b, back))
			require.Equal(t, tc.chainID, back.ToSpecReshare().ChainID)
			require.Equal(t, tc.contract, back.ToSpecReshare().ContractAddress)
			require.Equal(t, r.Owner, back.ToSpecReshare().Owner)
		})
	}
}

func jsonUint(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
