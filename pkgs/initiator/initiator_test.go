package initiator_test

import (
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	kyber_bls12381 "github.com/drand/kyber-bls12381"
	kyber_dkg "github.com/drand/kyber/share/dkg"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/herumi/bls-eth-go-binary/bls"
	e2m_core "github.com/ssvlabs/eth2-key-manager/core"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/dkg-spec/testing/stubs"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/initiator"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils/test_utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

var (
	rootCert     = []string{"../../integration_test/certs/rootCA.crt"}
	operatorCert = "../../integration_test/certs/localhost.crt"
	operatorKey  = "../../integration_test/certs/localhost.key"
)

var jsonStr = []byte(`[
  {
    "id": 1,
    "public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdkFXRFppc1d4TUV5MGNwdjhoanAKQThDMWNYZ3VseHkyK0tDNldpWGo3NThuMjl4b1NsNHV1SjgwQ2NqQXJqbGQrWkNEWmxvSlhtMk51L0FFOFRaMgpQRW1UZFcxcGp5TmV1N2RDUWtGTHF3b3JGZ1AzVWdxczdQSEpqSE1mOUtTb1Y0eUxlbkxwYlR0L2tEczJ1Y1c3CnUrY3hvZFJ4d01RZHZiN29mT0FhbVhxR1haZ0NhNHNvdHZmSW9RS1dDaW9MczcvUkM3dHJrUGJONW4rbHQyZWEKd1J1SFRTTlNZcEdmbi9ud0FROHVDaW55SnNQV0Q0NUhldG9GekNKSlBnNjYzVzE1K1VsWU9tQVJCcWtaSVBISAp5V25ORjZTS2tRalI2MDJwQ3RXTkZRMi9wUVFqblJXbUkrU2FjMHhXRVQ3UUlsVmYxSGZ2NWRnWE9OT05hTTlFClN3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
    "ip": "http://localhost:3030"
  },
  {
    "id": 2,
    "public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdnRVRWFlallqY3pBUWhnSTQ0S3cKcGZYZjhCNk1ZUjhOMzFmRVFLRGRDVmo5dUNPcHVybzYzSDdxWXNzMzVGaVdxNmRwMjR3M0dCRTAzR1llU1BSZgowTEVBVEJkYlhCVkY3WGR6ei9sV2UrblJNRG1Xdm1DTUZjRlRPRU5FYmhuTXVjOEQ1K3ZFTmo5cTQzbE4vejhqCmE2T2M4S2tEL2E4SW02Nm54ZkRhMjFyMzNaSW9GL1g5d0g2K25EN3Jockx5bzJub1lxaVJpT1NTTkp2R25UY08KazBmckk4b2xFNjR1clhxWXFLN2ZicXNaN082NnphN2ROTmc3MW1EWHlpdDlSTUlyR3lSME5xN0FUSkxwbytoTApEcldoY0h4M0NWb1dQZzNuR2phN0duVFhXU2FWb1JPSnBRVU9oYXgxNVJnZ2FBOHpodGgyOUorNnNNY2R6ZitQCkZ3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
    "ip": "http://localhost:3031"
  },
  {
    "id": 3,
    "public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdlFhZlo0ODJQYXRsYnRrOVdIb2MKZDBWdWNWWDk4QUlzenAvazlFTlYyQU82SVhQUXVqU1BtdUZrQTlibThsSllnWTJPb0lQU0RmK1JHWGNMc2R0VApzdEJhQ2JPL0pMOFlSejk4NURKejhBRlhDU0J3bW5mbzROSFptUjJGMVdMTE5CS2wzdVQ5Q1VLbC9RUnpKRFF1CjNNYVJ6eE5FVmdONWtvU1Nid0NxVDNDSCtjam5QU0pIeGhiaTNTaldOSnJFb3ZRUmN3ZUlpYXRrZEdVNWJOUkoKUW1LVldhYzhzVklYN2NDNE54V2RDNG1VM1RPK2Vlei90N2xVcnhSNjdnb21TbGdwaU5weFJ1M2dFajRkSWpINwpsZDlTYW1ObEJPeHV5N0lFMEJpdm5nSUdIKzVwcXZVTXhoM0N5WkVtMjFHd3JTRFhqcVpwWG92OEUwQkQ5eGY4ClN3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
    "ip": "http://localhost:3032"
  },
  {
    "id": 4,
    "public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBeFRWM2I5OHU4NmtzcEhQcWgrS2QKKzRHd0lSeEhwRHpEZjVlc3hjZytxaTlvbDRERmplUXMrbGloeUp5cGdOMXJwdTlQVnR5cXp2K3k5cEVNa0VXTgovYjBUQmdRMEp5TzdmNGliY1d5UUcrNGhVUS9XY3h1ZW5aUDA3S0VwTjh4Tk8xN3BzbmhRMXRqQVhybDNGN1lYCmlZdXl5Z0Rta2w0YjYrUDR6MjNhR01VSEtnTnJ5aFlZTFV4dWdycDVRTnJTV3lXNXFtb2EvYnJDenQ2RFJYb1UKU25JSkpSUVpPS2NnckdKMHVBYjJDRmtsL0xuaElxT2RZZ21aUG9oRmprVEorRnZNdkZsMjAwZ1BHbVpxUS9MMgpsM2ZBdmhZYlZRMlRVeUtmU2orYXZ1WUFZZnhKeG5OcWlmdkNkVGNmQzc3c0N0eFFERWVjY0pTVnVDbGZWeTFZCll3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
    "ip": "http://localhost:3033"
  }
]`)

func TestStartDKG(t *testing.T) {
	logger := zap.Must(zap.NewDevelopment()).Named("operator-tests")
	ops := wire.OperatorsCLI{}
	version := "test.version"
	stubClient := &stubs.Client{
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) {
			return nil, nil
		},
	}
	srv1 := test_utils.CreateTestOperatorFromFile(t, 1, "../../examples/operator1", version, operatorCert, operatorKey, stubClient)
	srv2 := test_utils.CreateTestOperatorFromFile(t, 2, "../../examples/operator2", version, operatorCert, operatorKey, stubClient)
	srv3 := test_utils.CreateTestOperatorFromFile(t, 3, "../../examples/operator3", version, operatorCert, operatorKey, stubClient)
	srv4 := test_utils.CreateTestOperatorFromFile(t, 4, "../../examples/operator4", version, operatorCert, operatorKey, stubClient)
	ops = append(
		ops,
		wire.OperatorCLI{Addr: srv1.HttpSrv.URL, ID: 1, PubKey: &srv1.PrivKey.PublicKey},
		wire.OperatorCLI{Addr: srv2.HttpSrv.URL, ID: 2, PubKey: &srv2.PrivKey.PublicKey},
		wire.OperatorCLI{Addr: srv3.HttpSrv.URL, ID: 3, PubKey: &srv3.PrivKey.PublicKey},
		wire.OperatorCLI{Addr: srv4.HttpSrv.URL, ID: 4, PubKey: &srv4.PrivKey.PublicKey},
	)
	withdraw := common.HexToAddress("0x0000000000000000000000000000000000000009")
	owner := common.HexToAddress("0x0000000000000000000000000000000000000007")
	withdrawCreds := spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, withdraw)
	hoodi, err := crypto.ResolveNetwork("hoodi")
	require.NoError(t, err)
	t.Run("happy flow", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		depositData, keyshares, proofs, err := intr.StartDKG(id, withdrawCreds, []uint64{1, 2, 3, 4}, hoodi, owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.NoError(t, err)
		err = validator.ValidateResults([]*wire.DepositDataCLI{depositData}, keyshares, [][]*wire.SignedProof{proofs}, 1, owner, 0, withdraw)
		require.NoError(t, err)
	})
	t.Run("test wrong amount of opeators < 4", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		_, _, _, err = intr.StartDKG(id, withdrawCreds, []uint64{1, 2, 3}, hoodi, owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.ErrorContains(t, err, "amount of operators should be 4,7,10,13: got 3")
	})
	t.Run("test wrong amount of opeators > 13", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		_, _, _, err = intr.StartDKG(id, withdrawCreds, []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}, hoodi, owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.ErrorContains(t, err, "amount of operators should be 4,7,10,13: got 14")
	})
	t.Run("test opeators not unique", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		_, _, _, err = intr.StartDKG(id, withdrawCreds, []uint64{1, 2, 3, 4, 5, 6, 7, 7, 9, 10, 11, 12, 12}, hoodi, owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.ErrorContains(t, err, "operator is not in given operator data list")
	})
	t.Run("happy flow with 0x02 compounding credentials", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		compoundingCreds := spec_crypto.WithdrawalCredentials(spec_crypto.CompoundingWithdrawalPrefix, withdraw)
		depositData, keyshares, proofs, err := intr.StartDKG(id, compoundingCreds, []uint64{1, 2, 3, 4}, hoodi, owner, 1, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.NoError(t, err)
		err = validator.ValidateResults([]*wire.DepositDataCLI{depositData}, keyshares, [][]*wire.SignedProof{proofs}, 1, owner, 1, withdraw)
		require.NoError(t, err)
		// Verify the deposit data has 0x02 prefix
		withdrawCreds, err := hex.DecodeString(depositData.WithdrawalCredentials)
		require.NoError(t, err)
		require.Equal(t, byte(0x02), withdrawCreds[0], "withdrawal credentials should have 0x02 prefix")
	})
	t.Run("invalid withdrawal credentials length", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		_, _, _, err = intr.StartDKG(id, []byte{0x01, 0x02, 0x03}, []uint64{1, 2, 3, 4}, hoodi, owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.ErrorContains(t, err, "withdrawal credentials must be 32 bytes")
	})
	t.Run("invalid 0x03 withdrawal credentials prefix", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()
		badCreds := make([]byte, 32)
		badCreds[0] = 0x03
		copy(badCreds[12:], withdraw[:])
		_, _, _, err = intr.StartDKG(id, badCreds, []uint64{1, 2, 3, 4}, hoodi, owner, 0, uint64(spec_crypto.MIN_ACTIVATION_BALANCE))
		require.ErrorContains(t, err, "invalid withdrawal credential prefix")
	})

	srv1.HttpSrv.Close()
	srv2.HttpSrv.Close()
	srv3.HttpSrv.Close()
	srv4.HttpSrv.Close()
}

func TestLoadOperators(t *testing.T) {
	t.Run("test load happy flow", func(t *testing.T) {
		var ops wire.OperatorsCLI
		err := json.Unmarshal(jsonStr, &ops)
		require.NoError(t, err)
		require.Len(t, ops, 4)
		require.Equal(t, ops[3].Addr, "http://localhost:3033", "addr not equal")
		key3, err := spec_crypto.ParseRSAPublicKey([]byte("LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdlFhZlo0ODJQYXRsYnRrOVdIb2MKZDBWdWNWWDk4QUlzenAvazlFTlYyQU82SVhQUXVqU1BtdUZrQTlibThsSllnWTJPb0lQU0RmK1JHWGNMc2R0VApzdEJhQ2JPL0pMOFlSejk4NURKejhBRlhDU0J3bW5mbzROSFptUjJGMVdMTE5CS2wzdVQ5Q1VLbC9RUnpKRFF1CjNNYVJ6eE5FVmdONWtvU1Nid0NxVDNDSCtjam5QU0pIeGhiaTNTaldOSnJFb3ZRUmN3ZUlpYXRrZEdVNWJOUkoKUW1LVldhYzhzVklYN2NDNE54V2RDNG1VM1RPK2Vlei90N2xVcnhSNjdnb21TbGdwaU5weFJ1M2dFajRkSWpINwpsZDlTYW1ObEJPeHV5N0lFMEJpdm5nSUdIKzVwcXZVTXhoM0N5WkVtMjFHd3JTRFhqcVpwWG92OEUwQkQ5eGY4ClN3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K"))
		require.NoError(t, err)
		require.True(t, ops[2].PubKey.Equal(key3), "pubkey not equal")
	})
	t.Run("test wrong pub key encoding", func(t *testing.T) {
		var ops wire.OperatorsCLI
		err := json.Unmarshal([]byte(`[
      {
        "id": 1,
        "public_key": "LS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdkFXRFppc1d4TUV5MGNwdjhoanAKQThDMWNYZ3VseHkyK0tDNldpWGo3NThuMjl4b1NsNHV1SjgwQ2NqQXJqbGQrWkNEWmxvSlhtMk51L0FFOFRaMgpQRW1UZFcxcGp5TmV1N2RDUWtGTHF3b3JGZ1AzVWdxczdQSEpqSE1mOUtTb1Y0eUxlbkxwYlR0L2tEczJ1Y1c3CnUrY3hvZFJ4d01RZHZiN29mT0FhbVhxR1haZ0NhNHNvdHZmSW9RS1dDaW9MczcvUkM3dHJrUGJONW4rbHQyZWEKd1J1SFRTTlNZcEdmbi9ud0FROHVDaW55SnNQV0Q0NUhldG9GekNKSlBnNjYzVzE1K1VsWU9tQVJCcWtaSVBISAp5V25ORjZTS2tRalI2MDJwQ3RXTkZRMi9wUVFqblJXbUkrU2FjMHhXRVQ3UUlsVmYxSGZ2NWRnWE9OT05hTTlFClN3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
        "ip": "http://localhost:3030"
      }
    ]`), &ops)
		require.ErrorContains(t, err, "decode PEM block")
	})
	t.Run("test wrong operator URL", func(t *testing.T) {
		var ops wire.OperatorsCLI
		err := json.Unmarshal([]byte(`[
      {
        "id": 1,
        "public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdkFXRFppc1d4TUV5MGNwdjhoanAKQThDMWNYZ3VseHkyK0tDNldpWGo3NThuMjl4b1NsNHV1SjgwQ2NqQXJqbGQrWkNEWmxvSlhtMk51L0FFOFRaMgpQRW1UZFcxcGp5TmV1N2RDUWtGTHF3b3JGZ1AzVWdxczdQSEpqSE1mOUtTb1Y0eUxlbkxwYlR0L2tEczJ1Y1c3CnUrY3hvZFJ4d01RZHZiN29mT0FhbVhxR1haZ0NhNHNvdHZmSW9RS1dDaW9MczcvUkM3dHJrUGJONW4rbHQyZWEKd1J1SFRTTlNZcEdmbi9ud0FROHVDaW55SnNQV0Q0NUhldG9GekNKSlBnNjYzVzE1K1VsWU9tQVJCcWtaSVBISAp5V25ORjZTS2tRalI2MDJwQ3RXTkZRMi9wUVFqblJXbUkrU2FjMHhXRVQ3UUlsVmYxSGZ2NWRnWE9OT05hTTlFClN3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
        "ip": "wrongURL"
      }
    ]`), &ops)
		require.ErrorContains(t, err, "invalid operator 1 URL")
	})
}

func generateOperators(ids []uint64) wire.OperatorsCLI {
	m := make([]wire.OperatorCLI, 0, len(ids))
	for _, i := range ids {
		m = append(m, wire.OperatorCLI{
			Addr: "",
			ID:   i,
			PubKey: &rsa.PublicKey{
				N: big.NewInt(1),
				E: 0,
			},
		})
	}
	return m
}

func TestValidateDKGParams(t *testing.T) {

	ops_1_13 := generateOperators([]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13})
	ops_not_serial := generateOperators([]uint64{1, 15, 3, 41, 5, 28, 7, 52, 9, 10, 104, 200, 13})

	tests := []struct {
		name    string
		ids     []uint64
		ops     wire.OperatorsCLI
		wantErr bool
		errMsg  string
	}{
		{
			name:    "less than 4 operators",
			ids:     []uint64{1, 2, 3},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 3",
		},
		{
			name:    "not valid number of operators",
			ids:     []uint64{1, 2, 3, 4, 5},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 5",
		},
		{
			name:    "not valid number of operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 8",
		},
		{
			name:    "not valid number of operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 9",
		},
		{
			name:    "not valid number of operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 11",
		},
		{
			name:    "not valid number of operators",
			ids:     []uint64{1, 2, 3, 4, 5, 7, 8, 9, 10, 11, 12},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 11",
		},
		{
			name:    "more than 13 operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14},
			ops:     nil, // doesn't matter should fail before
			wantErr: true,
			errMsg:  "amount of operators should be 4,7,10,13: got 14",
		},
		{
			name:    "duplicate operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 12},
			ops:     ops_1_13,
			wantErr: true,
			errMsg:  "operators ids should be unique in the list",
		},
		{
			name:    "4 valid operators",
			ids:     []uint64{1, 2, 3, 4},
			ops:     ops_1_13,
			wantErr: false,
		},
		{
			name:    "7 valid operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7},
			ops:     ops_1_13,
			wantErr: false,
		},
		{
			name:    "10 valid operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
			ops:     ops_1_13,
			wantErr: false,
		},
		{
			name:    "13 valid operators",
			ids:     []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13},
			ops:     ops_1_13,
			wantErr: false,
		},
		{
			name:    "other valid operators",
			ids:     []uint64{1, 15, 3, 41, 5, 28, 7, 52, 9, 10, 104, 200, 13},
			ops:     ops_not_serial,
			wantErr: false,
		},
		{
			name:    "op not in list",
			ids:     []uint64{1, 15, 21, 41, 5, 28, 7, 52, 9, 10, 104, 200, 13},
			ops:     ops_not_serial,
			wantErr: true,
			errMsg:  "operator is not in given operator data list",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := initiator.ValidatedOperatorData(tt.ids, tt.ops)
			switch {
			case tt.wantErr:
				if err == nil {
					t.Errorf("expected error but got none")
				} else if err.Error() != tt.errMsg {
					t.Errorf("expected error message %q but got %q", tt.errMsg, err.Error())
				}
			case err != nil:
				t.Errorf("unexpected error: %s", err)
			default:
				// verify list is ok
				need := len(tt.ids)
				for _, id := range tt.ids {
					for _, op := range res {
						if op.ID == id {
							need--
							break
						}
					}
				}

				require.Equal(t, need, 0)
			}
		})
	}
}

func TestRemoveTrailSlash(t *testing.T) {
	var jsonStr = []byte(`[
	{
		"id": 1,
		"public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdkFXRFppc1d4TUV5MGNwdjhoanAKQThDMWNYZ3VseHkyK0tDNldpWGo3NThuMjl4b1NsNHV1SjgwQ2NqQXJqbGQrWkNEWmxvSlhtMk51L0FFOFRaMgpQRW1UZFcxcGp5TmV1N2RDUWtGTHF3b3JGZ1AzVWdxczdQSEpqSE1mOUtTb1Y0eUxlbkxwYlR0L2tEczJ1Y1c3CnUrY3hvZFJ4d01RZHZiN29mT0FhbVhxR1haZ0NhNHNvdHZmSW9RS1dDaW9MczcvUkM3dHJrUGJONW4rbHQyZWEKd1J1SFRTTlNZcEdmbi9ud0FROHVDaW55SnNQV0Q0NUhldG9GekNKSlBnNjYzVzE1K1VsWU9tQVJCcWtaSVBISAp5V25ORjZTS2tRalI2MDJwQ3RXTkZRMi9wUVFqblJXbUkrU2FjMHhXRVQ3UUlsVmYxSGZ2NWRnWE9OT05hTTlFClN3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
		"ip": "http://localhost:3030"
	},
	{
		"id": 2,
		"public_key": "LS0tLS1CRUdJTiBSU0EgUFVCTElDIEtFWS0tLS0tCk1JSUJJakFOQmdrcWhraUc5dzBCQVFFRkFBT0NBUThBTUlJQkNnS0NBUUVBdnRVRWFlallqY3pBUWhnSTQ0S3cKcGZYZjhCNk1ZUjhOMzFmRVFLRGRDVmo5dUNPcHVybzYzSDdxWXNzMzVGaVdxNmRwMjR3M0dCRTAzR1llU1BSZgowTEVBVEJkYlhCVkY3WGR6ei9sV2UrblJNRG1Xdm1DTUZjRlRPRU5FYmhuTXVjOEQ1K3ZFTmo5cTQzbE4vejhqCmE2T2M4S2tEL2E4SW02Nm54ZkRhMjFyMzNaSW9GL1g5d0g2K25EN3Jockx5bzJub1lxaVJpT1NTTkp2R25UY08KazBmckk4b2xFNjR1clhxWXFLN2ZicXNaN082NnphN2ROTmc3MW1EWHlpdDlSTUlyR3lSME5xN0FUSkxwbytoTApEcldoY0h4M0NWb1dQZzNuR2phN0duVFhXU2FWb1JPSnBRVU9oYXgxNVJnZ2FBOHpodGgyOUorNnNNY2R6ZitQCkZ3SURBUUFCCi0tLS0tRU5EIFJTQSBQVUJMSUMgS0VZLS0tLS0K",
		"ip": "http://localhost:3031/"
	}
	]`)

	var ops wire.OperatorsCLI
	err := json.Unmarshal(jsonStr, &ops)

	require.Nil(t, err)
	require.Equal(t, "http://localhost:3030", ops[0].Addr)
	require.Equal(t, "http://localhost:3031", ops[1].Addr)
}

func TestDepositDataSigningAndVerification(t *testing.T) {
	tests := []struct {
		network                       e2m_core.Network
		testname                      string
		validatorPubKey               []byte
		validatorPrivKey              []byte
		withdrawalPubKey              []byte
		expectedWithdrawalCredentials []byte
		expectedSig                   []byte
		expectedRoot                  []byte
		expectedErr                   error
	}{
		{
			testname:                      "valid mainnet deposit",
			network:                       e2m_core.MainNetwork,
			validatorPubKey:               must(hex.DecodeString("b3d50de8d77299da8d830de1edfb34d3ce03c1941846e73870bb33f6de7b8a01383f6b32f55a1d038a4ddcb21a765194")),
			validatorPrivKey:              must(hex.DecodeString("175db1c5411459893301c3f2ebe740e5da07db8f17c2df4fa0be6d31a48a4f79")),
			withdrawalPubKey:              must(hex.DecodeString("8d176708b908f288cc0e9d43f75674e73c0db94026822c5ce2c3e0f9e773c9ee95fdba824302f1208c225b0ed2d54154")),
			expectedWithdrawalCredentials: must(hex.DecodeString("005b55a6c968852666b132a80f53712e5097b0fca86301a16992e695a8e86f16")),
			expectedSig:                   must(hex.DecodeString("8ab63bb2ef45d5fe4b5ba3b6aa2db122db350c05846b6ffc1415c603ba998226599a21aa65a8cb55c1b888767bdac2b51901d34cde41003c689b8c125fc67d3abd2527ccaf1390c13c3fc65a7422de8a7e29ae8e9736321606172c7b3bf6de36")),
			expectedRoot:                  must(hex.DecodeString("76139d2c8d8e87a4737ce7acbf97ce8980732921550c5443a8754635c11296d3")),
			expectedErr:                   nil,
		},
		{
			testname:                      "invalid mainnet deposit",
			network:                       e2m_core.MainNetwork,
			validatorPubKey:               must(hex.DecodeString("b3d50de8d77299da8d830de1edfb34d3ce03c1941846e73870bb33f6de7b8a01383f6b32f55a1d038a4ddcb21a765194")),
			validatorPrivKey:              must(hex.DecodeString("165db1c5411459893301c3f2ebe740e5da07db8f17c2df4fa0be6d31a48a4f79")),
			withdrawalPubKey:              must(hex.DecodeString("8d176708b908f288cc0e9d43f75674e73c0db94026822c5ce2c3e0f9e773c9ee95fdba824302f1208c225b0ed2d54154")),
			expectedWithdrawalCredentials: must(hex.DecodeString("005b55a6c968852666b132a80f53712e5097b0fca86301a16992e695a8e86f16")),
			expectedSig:                   must(hex.DecodeString("a88d0fd588836c5756ec7f2fe2bc8b6fc5723d018c8d31c8f42b239ac6cf7c2f9ae129caafaebb5f2f25e7821678b41819bc24f6eeebe0d8196cea13581f72ac501f3e7e9e4bc596e6a545ac109fb2ff1d7eb03923454dc5258718b43427a757")),
			expectedRoot:                  must(hex.DecodeString("76139d2c8d8e87a4737ce7acbf97ce8980732921550c5443a8754635c11296d3")),
			expectedErr:                   errors.New("failed to verify deposit roots: failed to verify deposit data: invalid signature"),
		},
		{
			testname:                      "valid prater deposit",
			network:                       e2m_core.PraterNetwork,
			validatorPubKey:               must(hex.DecodeString("b3d50de8d77299da8d830de1edfb34d3ce03c1941846e73870bb33f6de7b8a01383f6b32f55a1d038a4ddcb21a765194")),
			validatorPrivKey:              must(hex.DecodeString("175db1c5411459893301c3f2ebe740e5da07db8f17c2df4fa0be6d31a48a4f79")),
			withdrawalPubKey:              must(hex.DecodeString("8d176708b908f288cc0e9d43f75674e73c0db94026822c5ce2c3e0f9e773c9ee95fdba824302f1208c225b0ed2d54154")),
			expectedWithdrawalCredentials: must(hex.DecodeString("005b55a6c968852666b132a80f53712e5097b0fca86301a16992e695a8e86f16")),
			expectedSig:                   must(hex.DecodeString("a88d0fd588836c5756ec7f2fe2bc8b6fc5723d018c8d31c8f42b239ac6cf7c2f9ae129caafaebb5f2f25e7821678b41819bc24f6eeebe0d8196cea13581f72ac501f3e7e9e4bc596e6a545ac109fb2ff1d7eb03923454dc5258718b43427a757")),
			expectedRoot:                  must(hex.DecodeString("aa940a26af67a676bcd807b0fd3f39aadbfc6862e380e115051683e1fccc0171")),
			expectedErr:                   nil,
		},
	}

	require.NoError(t, e2m_core.InitBLS())

	for _, test := range tests {
		t.Run(test.testname, func(t *testing.T) {
			sk := &bls.SecretKey{}
			err := sk.SetHexString(hex.EncodeToString(test.validatorPrivKey))
			require.NoError(t, err)

			// create data
			depositData, err := crypto.SignDepositMessage(
				test.network,
				sk,
				&phase0.DepositMessage{
					PublicKey:             phase0.BLSPubKey(test.validatorPubKey),
					WithdrawalCredentials: crypto.BLSWithdrawalCredentials(test.withdrawalPubKey),
					Amount:                spec_crypto.MIN_ACTIVATION_BALANCE,
				},
			)
			require.NoError(t, err)

			depositDataCLI, err := crypto.BuildDepositDataCLI(test.network, depositData, wire.DepositCliVersion)
			require.NoError(t, err)
			err = crypto.ValidateDepositDataCLIBLS(depositDataCLI, test.withdrawalPubKey)
			if test.expectedErr != nil {
				require.Error(t, err)
				require.Contains(t, err.Error(), test.expectedErr.Error())
				return
			}
			require.NoError(t, err)

			require.Equal(t, sk.GetPublicKey().SerializeToHexStr(), depositDataCLI.PubKey, "0x")
			require.Equal(t, test.expectedWithdrawalCredentials, depositData.WithdrawalCredentials)
			require.Equal(t, spec_crypto.MIN_ACTIVATION_BALANCE, depositData.Amount)
			require.Equal(t, hex.EncodeToString(test.expectedRoot), depositDataCLI.DepositDataRoot)
			require.Equal(t, hex.EncodeToString(test.expectedSig), depositDataCLI.Signature, "0x")
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestDKGFailWithOperatorsMisbehave(t *testing.T) {
	logger := zap.Must(zap.NewDevelopment()).Named("operator-tests")
	ops := wire.OperatorsCLI{}
	version := "test.version"
	stubClient := &stubs.Client{
		CallContractF: func(call ethereum.CallMsg) ([]byte, error) {
			return nil, nil
		},
	}
	srv1 := test_utils.CreateTestOperatorFromFile(t, 1, "../../examples/operator1", version, operatorCert, operatorKey, stubClient)
	srv2 := test_utils.CreateTestOperatorFromFile(t, 2, "../../examples/operator2", version, operatorCert, operatorKey, stubClient)
	srv3 := test_utils.CreateTestOperatorFromFile(t, 3, "../../examples/operator3", version, operatorCert, operatorKey, stubClient)
	srv4 := test_utils.CreateTestOperatorFromFile(t, 4, "../../examples/operator4", version, operatorCert, operatorKey, stubClient)

	ops = append(
		ops,
		wire.OperatorCLI{Addr: srv1.HttpSrv.URL, ID: 1, PubKey: &srv1.PrivKey.PublicKey},
		wire.OperatorCLI{Addr: srv2.HttpSrv.URL, ID: 2, PubKey: &srv2.PrivKey.PublicKey},
		wire.OperatorCLI{Addr: srv3.HttpSrv.URL, ID: 3, PubKey: &srv3.PrivKey.PublicKey},
		wire.OperatorCLI{Addr: srv4.HttpSrv.URL, ID: 4, PubKey: &srv4.PrivKey.PublicKey},
	)
	withdraw := common.HexToAddress("0x0000000000000000000000000000000000000009")
	owner := common.HexToAddress("0x0000000000000000000000000000000000000007")
	ids := []uint64{1, 2, 3, 4}
	t.Run("operator cheat with deal bundle", func(t *testing.T) {
		intr, err := initiator.New(ops, logger, "test.version", rootCert, false)
		require.NoError(t, err)
		id := spec.NewID()

		ops, err := initiator.ValidatedOperatorData(ids, intr.Operators)
		require.NoError(t, err)
		threshold := utils.GetThreshold(ids)
		init := &spec.Init{
			Operators:             ops,
			T:                     uint64(threshold), //nolint:gosec // threshold is always a small positive int
			WithdrawalCredentials: spec_crypto.WithdrawalCredentials(spec_crypto.ETH1WithdrawalPrefix, withdraw),
			Fork:                  e2m_core.HoodiNetwork.GenesisForkVersion(),
			Owner:                 owner,
			Nonce:                 0,
			Amount:                uint64(spec_crypto.MIN_ACTIVATION_BALANCE),
			ChainID:               560048,
			ContractAddress:       common.HexToAddress("0x80b1D93D1b27d0C2f6Bf11F8A29337537De575d2"),
		}

		exchangeMsgs, _, err := intr.SendInitMsg(id, init, ops)
		require.NoError(t, err)
		pub, err := spec_crypto.EncodeRSAPublicKey(&intr.PrivateKey.PublicKey)
		require.NoError(t, err)
		instanceID, err := utils.GetInstanceIDfromMsg(init, id, pub)
		require.NoError(t, err)
		kyberMsgs, _, err := intr.SendExchangeMsgs(instanceID, exchangeMsgs, ops)
		require.NoError(t, err)

		tsp := &wire.SignedTransport{}
		err = tsp.UnmarshalSSZ(kyberMsgs[1])
		require.NoError(t, err)

		kyberMsg := &wire.KyberMessage{}
		err = kyberMsg.UnmarshalSSZ(tsp.Message.Data)
		require.NoError(t, err)

		// decode deal bundle
		d, err := wire.DecodeDealBundle(kyberMsg.Data, kyber_bls12381.NewBLS12381Suite().G1().(kyber_dkg.Suite))
		require.NoError(t, err)

		// try to cheat
		cheatDealShare, err := hex.DecodeString("a262a2a96d170658f68cf2450106949e92b9c415c3add2dbb8ce1a09886cf24f12f4f2ff1043b372090b06ce9a328a6f64b4279125902a244a22aa4ae30e16249186b1ae3a2c2c6a29634215a84e86fae66862013d8db1cdc930a8b1502750d8")
		require.NoError(t, err)
		d.Deals[0].EncryptedShare = cheatDealShare
		bundle := &kyber_dkg.DealBundle{
			DealerIndex: d.DealerIndex,
			Deals:       d.Deals,
			Public:      d.Public,
			SessionID:   d.SessionID,
			Signature:   d.Signature,
		}

		byts, err := wire.EncodeDealBundle(bundle)
		require.NoError(t, err)

		// send corrupted kyber message to get justification error from protocol
		msg := &wire.KyberMessage{
			Type: wire.KyberDealBundleMessageType,
			Data: byts,
		}
		byts, err = msg.MarshalSSZ()
		require.NoError(t, err)

		trsp := &wire.Transport{
			Type:       wire.KyberMessageType,
			Identifier: instanceID,
			Data:       byts,
			Version:    intr.Version,
		}
		bts, err := trsp.MarshalSSZ()
		require.NoError(t, err)

		// Sign message with RSA private key
		sign, err := srv1.Srv.State.Sign(bts)
		require.NoError(t, err)

		pubOp, err := spec_crypto.EncodeRSAPublicKey(&srv1.Srv.State.PrivateKey.PublicKey)
		require.NoError(t, err)

		signed := &wire.SignedTransport{
			Message:   trsp,
			Signer:    pubOp,
			Signature: sign,
		}
		final, err := signed.MarshalSSZ()
		kyberMsgs[srv1.ID] = final
		require.NoError(t, err)

		dkgResult, errs, err := intr.SendKyberMsgs(instanceID, kyberMsgs, ops)
		require.NoError(t, err)

		for _, err := range errs {
			require.NoError(t, err)
		}
		var finalResults [][]byte
		for _, res := range dkgResult {
			finalResults = append(finalResults, res)
		}

		_, _, _, err = intr.CreateCeremonyResults(finalResults, instanceID, init.Operators, init.WithdrawalCredentials, nil, init.Fork, init.Owner, init.Nonce, phase0.Gwei(init.Amount), init.ChainID, init.ContractAddress)
		require.ErrorContains(t, err, "protocol failed with response complaints")
	})

	srv1.HttpSrv.Close()
	srv2.HttpSrv.Close()
	srv3.HttpSrv.Close()
	srv4.HttpSrv.Close()
}
