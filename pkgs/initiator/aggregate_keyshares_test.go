package initiator_test

// The aggregate keyshares file of a batch is a v2.0.0 file of the batch's v2.0.0 items, unchanged
// and in order, all on one deployment. Legacy items, mixed batches and items of other deployments
// are refused.

import (
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

func aggregateItem(version string, nonce uint64, chainID *uint64, contract *common.Address) *wire.KeySharesCLI {
	return &wire.KeySharesCLI{
		Version: version,
		Shares: []*wire.Data{{
			ShareData: wire.ShareData{
				OwnerNonce:      nonce,
				OwnerAddress:    "0x0000000000000000000000000000000000000033",
				PublicKey:       "0xaa",
				Operators:       []*spec.Operator{{ID: 1}, {ID: 2}, {ID: 3}, {ID: 4}},
				ChainID:         chainID,
				ContractAddress: contract,
			},
			Payload: wire.Payload{PublicKey: "0xaa", OperatorIDs: []uint64{1, 2, 3, 4}, SharesData: "0x01"},
		}},
	}
}

func TestGenerateAggregatesKeysharesV200(t *testing.T) {
	hoodiChain, otherChain := uint64(560048), uint64(1)
	hoodiContract := common.HexToAddress("0x58410Bef803ECd7E63B23664C586A6DB72DAf59c")
	otherContract := common.HexToAddress("0xDD9BC35aE942eF0cFa76930954a156B3fF30a4E1")
	v2 := func(nonce uint64) *wire.KeySharesCLI {
		return aggregateItem(wire.KeysharesVersionV200, nonce, &hoodiChain, &hoodiContract)
	}
	t.Run("v2.0.0", func(t *testing.T) {
		in := []*wire.KeySharesCLI{v2(1), v2(2), v2(3)}
		want := []wire.Data{*in[0].Shares[0], *in[1].Shares[0], *in[2].Shares[0]}
		ks, err := initiator.GenerateAggregatesKeyshares(in)
		require.NoError(t, err)
		require.Equal(t, wire.KeysharesVersionV200, ks.Version)
		require.Len(t, ks.Shares, 3)
		for i := range want {
			require.Equal(t, want[i], *ks.Shares[i], "item %d unchanged and in order", i)
		}
	})
	refused := map[string][]*wire.KeySharesCLI{
		"legacy_v1.2.0":     {aggregateItem("v1.2.0", 1, nil, nil)},
		"legacy_v1.1.0":     {aggregateItem("v1.1.0", 1, nil, nil)},
		"mixed":             {v2(1), aggregateItem("v1.2.0", 2, nil, nil)},
		"no_chainId":        {v2(1), aggregateItem(wire.KeysharesVersionV200, 2, nil, &hoodiContract)},
		"no_contract":       {v2(1), aggregateItem(wire.KeysharesVersionV200, 2, &hoodiChain, nil)},
		"other_chainId":     {v2(1), aggregateItem(wire.KeysharesVersionV200, 2, &otherChain, &hoodiContract)},
		"other_contract":    {v2(1), aggregateItem(wire.KeysharesVersionV200, 2, &hoodiChain, &otherContract)},
		"unknown_version":   {aggregateItem("v2.0.1", 1, &hoodiChain, &hoodiContract)},
		"two_items_in_file": {{Version: wire.KeysharesVersionV200, Shares: []*wire.Data{v2(1).Shares[0], v2(2).Shares[0]}}},
	}
	for _, name := range []string{"legacy_v1.2.0", "legacy_v1.1.0", "mixed", "no_chainId", "no_contract", "other_chainId", "other_contract", "unknown_version", "two_items_in_file"} {
		t.Run("refused/"+name, func(t *testing.T) {
			ks, err := initiator.GenerateAggregatesKeyshares(refused[name])
			require.Error(t, err)
			require.Nil(t, ks)
		})
	}
	t.Run("refused/empty", func(t *testing.T) {
		ks, err := initiator.GenerateAggregatesKeyshares(nil)
		require.Error(t, err)
		require.Nil(t, ks)
	})
}
