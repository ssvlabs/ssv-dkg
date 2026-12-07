package integration_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// Every operator taking part in a reshare runs the initiator's version, including an operator
// that is only in the old committee. A reshare where such an operator reports another version
// fails with the version mismatch, although the rest of the old committee meets the threshold.
func TestReshareRefusesOldOnlyMemberOnOtherVersion(t *testing.T) {
	t.Parallel()
	all := append(append([]uint64{}, defaultOperatorIDs...), 144)
	for _, n := range []int{4, 7} {
		t.Run(fmt.Sprintf("n_%d", n), func(t *testing.T) {
			t.Parallel()
			oldIDs := all[:n]
			newIDs := all[1 : n+1]
			oldOnly := all[0]
			e := newCeremonyEnv(t, hoodiNode(), all[:n+1])
			proofs := e.initValidator(t, testNetwork, oldIDs)
			amount := uint64(spec_crypto.MIN_ACTIVATION_BALANCE)
			reshare := func(nonce uint64) ([]*wire.KeySharesCLI, error) {
				t.Helper()
				msg, err := e.clnt.ConstructReshareMessage(oldIDs, newIDs, proofs[0].Proof.ValidatorPubKey, testNetwork, eth1Creds(e.withdraw), e.owner, nonce, amount, proofs)
				require.NoError(t, err)
				_, ks, _, err := executeReshare(t, e.clnt, []*wire.ReshareMessage{msg}, e.sk)
				return ks, err
			}

			ks, err := reshare(1)
			require.NoError(t, err, "control before")
			require.Len(t, ks, 1)

			e.byID[oldOnly].Srv.State.Version = []byte("other.version")
			ks, err = reshare(2)
			require.ErrorContains(t, err, "wrong version")
			require.ErrorContains(t, err, fmt.Sprintf("operator %d", oldOnly))
			require.Nil(t, ks)

			e.byID[oldOnly].Srv.State.Version = []byte(testVersion)
			ks, err = reshare(3)
			require.NoError(t, err, "control after")
			require.Len(t, ks, 1)
		})
	}
}
