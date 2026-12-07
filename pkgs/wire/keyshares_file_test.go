package wire_test

// Tests of the keyshares file format.
//
// A keyshares file has a version. v1.1.0 and v1.2.0 files hold shares data without share proofs
// (the legacy layout); v2.0.0 files hold shares data with share proofs and record, in every item's
// data, the chain ID (a JSON number) and the SSV contract address (EIP-55 text) the registration
// is for, with the field names and types of the SSV SDK's v2.0.0 item. Any other version is
// refused. For each of the two fields, a value that is present, a value that is present but not
// valid, and an omitted field are three distinct outcomes: the value is kept, decoding fails, or
// the field stays unset for the reader to judge against the file version.

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

const (
	ksHoodiContract = "0x58410Bef803ECd7E63B23664C586A6DB72DAf59c"
	ksStageContract = "0xc07B3E9671f884FDa67E1e7D43d952E0e1369fd8"
	ksOwner         = "0x81592c3DE184A3E2c0DCB5a261BC107Bfa91f494"
	ksValidator     = "0xb1b741af1f7f3064f13a860eafd644eba346b1852852a41fae6e229c18b04e76351be4d817788555153daa2b992acabc"
)

// shareDataJSON returns the data object of an item with the given extra members appended, written in
// the order the SDK writes them.
func shareDataJSON(extra string) string {
	s := `{"ownerNonce":7,"ownerAddress":"` + ksOwner + `","publicKey":"` + ksValidator + `","operators":[{"id":1,"operatorKey":"a2V5MQ=="},{"id":2,"operatorKey":"a2V5Mg=="}]`
	if extra != "" {
		s += "," + extra
	}
	return s + "}"
}

func TestKeysharesVersionLayout(t *testing.T) {
	for _, v := range []string{"v1.1.0", "v1.2.0"} {
		t.Run(v, func(t *testing.T) {
			l, err := wire.KeysharesVersionLayout(v)
			require.NoError(t, err)
			require.Equal(t, wire.LegacyLayout, l)
		})
	}
	t.Run("v2.0.0", func(t *testing.T) {
		l, err := wire.KeysharesVersionLayout("v2.0.0")
		require.NoError(t, err)
		require.Equal(t, wire.SharePoPLayout, l)
	})
	require.NotEqual(t, wire.LegacyLayout, wire.SharePoPLayout)

	unknown := map[string]string{
		"empty":            "",
		"v1.0.0":           "v1.0.0",
		"v1.3.0":           "v1.3.0",
		"v2.0.1":           "v2.0.1",
		"v2.1.0":           "v2.1.0",
		"v3.0.0":           "v3.0.0",
		"v2":               "v2",
		"v2.0":             "v2.0",
		"no_prefix":        "2.0.0",
		"uppercase_prefix": "V2.0.0",
		"leading_space":    " v2.0.0",
		"trailing_space":   "v2.0.0 ",
		"trailing_newline": "v1.2.0\n",
		"prerelease":       "v2.0.0-rc.1",
	}
	for _, name := range []string{"empty", "v1.0.0", "v1.3.0", "v2.0.1", "v2.1.0", "v3.0.0", "v2", "v2.0", "no_prefix",
		"uppercase_prefix", "leading_space", "trailing_space", "trailing_newline", "prerelease"} {
		v := unknown[name]
		t.Run("unknown/"+name, func(t *testing.T) {
			_, err := wire.KeysharesVersionLayout(v)
			require.Error(t, err)
			require.True(t, errors.Is(err, wire.ErrUnknownKeysharesVersion), "got %v", err)
			require.Contains(t, err.Error(), strconv.Quote(v), "the error names the version as given")
		})
	}
}

func TestShareDataDomainPresent(t *testing.T) {
	cases := map[string]struct {
		chain    string
		want     uint64
		contract string
	}{
		"hoodi":          {"560048", 560048, ksHoodiContract},
		"hoodi-stage":    {"560048", 560048, ksStageContract},
		"zero_chain":     {"0", 0, ksHoodiContract},
		"safe_max":       {"9007199254740991", 1<<53 - 1, ksHoodiContract},
		"above_safe_max": {"9007199254740993", 1<<53 + 1, ksHoodiContract},
		"max_uint64":     {"18446744073709551615", math.MaxUint64, ksStageContract},
		"zero_address":   {"1", 1, "0x0000000000000000000000000000000000000000"},
	}
	for _, name := range []string{"hoodi", "hoodi-stage", "zero_chain", "safe_max", "above_safe_max", "max_uint64", "zero_address"} {
		c := cases[name]
		t.Run(name, func(t *testing.T) {
			in := shareDataJSON(`"chainId":` + c.chain + `,"contractAddress":"` + c.contract + `"`)
			sd := &wire.ShareData{}
			require.NoError(t, json.Unmarshal([]byte(in), sd))
			require.NotNil(t, sd.ChainID)
			require.Equal(t, c.want, *sd.ChainID)
			require.NotNil(t, sd.ContractAddress)
			require.Equal(t, common.HexToAddress(c.contract), *sd.ContractAddress)

			// Written back byte for byte: the SDK's member order, the chain ID as a JSON number with
			// every digit, the contract as EIP-55 text.
			out, err := json.Marshal(sd)
			require.NoError(t, err)
			require.Equal(t, in, string(out))
			require.Contains(t, string(out), `"chainId":`+c.chain+`,`)
		})
	}
}

func TestShareDataDomainAbsent(t *testing.T) {
	t.Run("both", func(t *testing.T) {
		sd := &wire.ShareData{}
		require.NoError(t, json.Unmarshal([]byte(shareDataJSON("")), sd))
		require.Nil(t, sd.ChainID)
		require.Nil(t, sd.ContractAddress)
		out, err := json.Marshal(sd)
		require.NoError(t, err)
		// A legacy item is written as before, without either member.
		require.Equal(t, shareDataJSON(""), string(out))
		require.NotContains(t, string(out), "chainId")
		require.NotContains(t, string(out), "contractAddress")
	})
	t.Run("chainId", func(t *testing.T) {
		sd := &wire.ShareData{}
		require.NoError(t, json.Unmarshal([]byte(shareDataJSON(`"contractAddress":"`+ksHoodiContract+`"`)), sd))
		require.Nil(t, sd.ChainID)
		require.NotNil(t, sd.ContractAddress)
		out, err := json.Marshal(sd)
		require.NoError(t, err)
		require.NotContains(t, string(out), "chainId")
	})
	t.Run("contractAddress", func(t *testing.T) {
		sd := &wire.ShareData{}
		require.NoError(t, json.Unmarshal([]byte(shareDataJSON(`"chainId":560048`)), sd))
		require.NotNil(t, sd.ChainID)
		require.Nil(t, sd.ContractAddress)
		out, err := json.Marshal(sd)
		require.NoError(t, err)
		require.NotContains(t, string(out), "contractAddress")
	})
}

func TestShareDataDomainInvalid(t *testing.T) {
	chain := map[string]string{
		"null":           `null`,
		"string":         `"560048"`,
		"hex_string":     `"0x88bb0"`,
		"negative":       `-1`,
		"fraction":       `560048.5`,
		"trailing_zero":  `560048.0`,
		"exponent":       `5.60048e5`,
		"exponent_int":   `1e3`,
		"overflow":       `18446744073709551616`,
		"bool":           `true`,
		"object":         `{}`,
		"array":          `[560048]`,
		"empty_string":   `""`,
		"negative_zero":  `-0`,
		"large_negative": `-560048`,
	}
	for _, name := range []string{"null", "string", "hex_string", "negative", "fraction", "trailing_zero", "exponent",
		"exponent_int", "overflow", "bool", "object", "array", "empty_string", "negative_zero", "large_negative"} {
		v := chain[name]
		t.Run("chainId/"+name, func(t *testing.T) {
			sd := &wire.ShareData{}
			err := json.Unmarshal([]byte(shareDataJSON(`"chainId":`+v+`,"contractAddress":"`+ksHoodiContract+`"`)), sd)
			require.Error(t, err)
			require.True(t, errors.Is(err, wire.ErrInvalidChainID), "got %v", err)
			require.False(t, errors.Is(err, wire.ErrInvalidContractAddress))
		})
	}

	lower := strings.ToLower(ksHoodiContract)
	upper := "0x" + strings.ToUpper(ksHoodiContract[2:])
	// One letter of the checksummed text with its case changed.
	badSum := []byte(ksHoodiContract)
	for i := 2; i < len(badSum); i++ {
		if c := badSum[i]; c >= 'a' && c <= 'f' {
			badSum[i] = c - 'a' + 'A'
			break
		}
	}
	contract := map[string]string{
		"null":           `null`,
		"lowercase":      strconv.Quote(lower),
		"uppercase":      strconv.Quote(upper),
		"bad_checksum":   strconv.Quote(string(badSum)),
		"no_prefix":      strconv.Quote(ksHoodiContract[2:]),
		"upper_prefix":   strconv.Quote("0X" + ksHoodiContract[2:]),
		"short":          strconv.Quote(ksHoodiContract[:41]),
		"long":           strconv.Quote(ksHoodiContract + "00"),
		"bytes_19":       strconv.Quote(ksHoodiContract[:40]),
		"not_hex":        strconv.Quote("0x58410Bef803ECd7E63B23664C586A6DB72DAf59g"),
		"empty":          `""`,
		"number":         `123`,
		"object":         `{}`,
		"padded":         strconv.Quote(" " + ksHoodiContract),
		"prefix_only":    `"0x"`,
		"raw_bytes_list": `[88,65]`,
	}
	for _, name := range []string{"null", "lowercase", "uppercase", "bad_checksum", "no_prefix", "upper_prefix", "short",
		"long", "bytes_19", "not_hex", "empty", "number", "object", "padded", "prefix_only", "raw_bytes_list"} {
		v := contract[name]
		t.Run("contractAddress/"+name, func(t *testing.T) {
			sd := &wire.ShareData{}
			err := json.Unmarshal([]byte(shareDataJSON(`"chainId":560048,"contractAddress":`+v)), sd)
			require.Error(t, err)
			require.True(t, errors.Is(err, wire.ErrInvalidContractAddress), "got %v", err)
			require.False(t, errors.Is(err, wire.ErrInvalidChainID))
		})
	}
	require.NotEqual(t, string(badSum), ksHoodiContract)
}

// The three outcomes are distinct for each field: one table, compared side by side.
func TestShareDataDomainOutcomesAreDistinct(t *testing.T) {
	type outcome struct {
		err   error
		chain *uint64
		addr  *common.Address
	}
	decode := func(extra string) outcome {
		sd := &wire.ShareData{}
		err := json.Unmarshal([]byte(shareDataJSON(extra)), sd)
		return outcome{err, sd.ChainID, sd.ContractAddress}
	}
	present := decode(`"chainId":560048,"contractAddress":"` + ksHoodiContract + `"`)
	invalidChain := decode(`"chainId":"560048","contractAddress":"` + ksHoodiContract + `"`)
	nullChain := decode(`"chainId":null,"contractAddress":"` + ksHoodiContract + `"`)
	absentChain := decode(`"contractAddress":"` + ksHoodiContract + `"`)
	invalidAddr := decode(`"chainId":560048,"contractAddress":"` + strings.ToLower(ksHoodiContract) + `"`)
	nullAddr := decode(`"chainId":560048,"contractAddress":null`)
	absentAddr := decode(`"chainId":560048`)

	t.Run("chainId", func(t *testing.T) {
		require.NoError(t, present.err)
		require.NotNil(t, present.chain)
		require.ErrorIs(t, invalidChain.err, wire.ErrInvalidChainID)
		require.ErrorIs(t, nullChain.err, wire.ErrInvalidChainID)
		require.NoError(t, absentChain.err)
		require.Nil(t, absentChain.chain)
		require.NotNil(t, absentChain.addr)
	})
	t.Run("contractAddress", func(t *testing.T) {
		require.NotNil(t, present.addr)
		require.ErrorIs(t, invalidAddr.err, wire.ErrInvalidContractAddress)
		require.ErrorIs(t, nullAddr.err, wire.ErrInvalidContractAddress)
		require.NoError(t, absentAddr.err)
		require.Nil(t, absentAddr.addr)
		require.NotNil(t, absentAddr.chain)
	})
}

// A whole v2.0.0 file, written by the SDK's item schema, reads and writes back unchanged; so does an
// item of each legacy version.
func TestKeysharesFileJSONRoundTrip(t *testing.T) {
	item := func(extra string) string {
		return `{"data":` + shareDataJSON(extra) + `,"payload":{"publicKey":"` + ksValidator + `","operatorIds":[1,2],"sharesData":"0x00"}}`
	}
	files := map[string]string{
		"v2.0.0": `{"version":"v2.0.0","createdAt":"2026-12-01T10:00:00Z","shares":[` +
			item(`"chainId":560048,"contractAddress":"`+ksHoodiContract+`"`) + `,` +
			item(`"chainId":560048,"contractAddress":"`+ksStageContract+`"`) + `]}`,
		"v1.2.0": `{"version":"v1.2.0","createdAt":"2024-10-21T10:30:58.502Z","shares":[` + item("") + `]}`,
		"v1.1.0": `{"version":"v1.1.0","createdAt":"2024-03-18T10:22:07.926Z","shares":[` + item("") + `]}`,
	}
	for _, v := range []string{"v2.0.0", "v1.2.0", "v1.1.0"} {
		t.Run(v, func(t *testing.T) {
			ks := &wire.KeySharesCLI{}
			require.NoError(t, json.Unmarshal([]byte(files[v]), ks))
			require.Equal(t, v, ks.Version)
			out, err := json.Marshal(ks)
			require.NoError(t, err)
			require.JSONEq(t, files[v], string(out))
			for _, s := range ks.Shares {
				if v == "v2.0.0" {
					require.NotNil(t, s.ShareData.ChainID)
					require.NotNil(t, s.ShareData.ContractAddress)
				} else {
					require.Nil(t, s.ShareData.ChainID)
					require.Nil(t, s.ShareData.ContractAddress)
				}
			}
		})
	}
	t.Run("item_order_kept", func(t *testing.T) {
		ks := &wire.KeySharesCLI{}
		require.NoError(t, json.Unmarshal([]byte(files["v2.0.0"]), ks))
		require.Len(t, ks.Shares, 2)
		require.NotNil(t, ks.Shares[0].ShareData.ContractAddress)
		require.NotNil(t, ks.Shares[1].ShareData.ContractAddress)
		require.Equal(t, common.HexToAddress(ksHoodiContract), *ks.Shares[0].ShareData.ContractAddress)
		require.Equal(t, common.HexToAddress(ksStageContract), *ks.Shares[1].ShareData.ContractAddress)
	})
}

// A decoded value is not shared with the decoder's input or with another item.
func TestShareDataDomainValuesAreOwned(t *testing.T) {
	in := []byte(shareDataJSON(`"chainId":560048,"contractAddress":"` + ksHoodiContract + `"`))
	a, b := &wire.ShareData{}, &wire.ShareData{}
	require.NoError(t, json.Unmarshal(in, a))
	require.NoError(t, json.Unmarshal(in, b))
	require.NotNil(t, a.ChainID)
	require.NotNil(t, a.ContractAddress)
	require.NotNil(t, b.ChainID)
	require.NotNil(t, b.ContractAddress)
	*a.ChainID = 1
	*a.ContractAddress = common.Address{}
	require.Equal(t, uint64(560048), *b.ChainID)
	require.Equal(t, common.HexToAddress(ksHoodiContract), *b.ContractAddress)
	for i := range in {
		in[i] = ' '
	}
	require.Equal(t, uint64(560048), *b.ChainID)
	require.True(t, bytes.Equal(common.HexToAddress(ksHoodiContract).Bytes(), b.ContractAddress.Bytes()))
}
