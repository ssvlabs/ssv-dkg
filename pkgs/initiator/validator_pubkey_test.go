package initiator

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	spec "github.com/ssvlabs/dkg-spec"
)

func resultWithKey(operatorID uint64, pk []byte) *spec.Result {
	return &spec.Result{OperatorID: operatorID, SignedProof: spec.SignedProof{Proof: &spec.Proof{ValidatorPubKey: pk}}}
}

// The results of a ceremony must carry one validator public key. When they carry several, no
// operator is blamed, whatever its position: the error lists each key with its senders.
func TestSameValidatorPubKey(t *testing.T) {
	a, b := bytes.Repeat([]byte{0xaa}, 48), bytes.Repeat([]byte{0xbb}, 48)
	results := func(keys ...[]byte) []*spec.Result {
		var out []*spec.Result
		for i, pk := range keys {
			out = append(out, resultWithKey(uint64(i+1), pk)) //nolint:gosec // small values
		}
		return out
	}
	require.NoError(t, sameValidatorPubKey(results(a, a, a, a)))
	require.NoError(t, sameValidatorPubKey(nil))

	for _, c := range []struct {
		name string
		keys [][]byte
		want string
	}{
		{name: "lowest_id_differs", keys: [][]byte{b, a, a, a}, want: fmt.Sprintf("%x from operators [1]; %x from operators [2 3 4]", b, a)},
		{name: "highest_id_differs", keys: [][]byte{a, a, a, b}, want: fmt.Sprintf("%x from operators [1 2 3]; %x from operators [4]", a, b)},
		{name: "middle_id_differs", keys: [][]byte{a, b, a, a}, want: fmt.Sprintf("%x from operators [1 3 4]; %x from operators [2]", a, b)},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := sameValidatorPubKey(results(c.keys...))
			require.EqualError(t, err, "operators sent different validator public keys: "+c.want)
		})
	}
	t.Run("no_key", func(t *testing.T) {
		require.EqualError(t, sameValidatorPubKey(results(a, a, nil, a)), "operator 3 sent no validator public key")
		require.EqualError(t, sameValidatorPubKey(results([]byte{}, b, a, a)), "operator 1 sent no validator public key")
	})
}
