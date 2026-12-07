package validator

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
)

// ValidateResults checks the output of a ceremony: the deposit data, keyshares items and proofs of
// every validator. The keyshares file version decides the layout; the items of a v2.0.0 file must
// all record the same enabled deployment, on which they are checked.
func ValidateResults(
	allDepositData []*wire.DepositDataCLI,
	allKeyshares *wire.KeySharesCLI,
	allProofs [][]*wire.SignedProof,
	expectedValidatorCount int,
	expectedOwnerAddress common.Address,
	expectedOwnerNonce uint64,
	expectedWithdrawAddress common.Address,
) error {
	return validateResults(allDepositData, allKeyshares, allProofs, expectedValidatorCount, expectedOwnerAddress, expectedOwnerNonce,
		expectedWithdrawAddress, nil)
}

// ValidateSharePoPResults checks the v2.0.0 output of a ceremony that ran on network.
func ValidateSharePoPResults(
	allDepositData []*wire.DepositDataCLI,
	allKeyshares *wire.KeySharesCLI,
	allProofs [][]*wire.SignedProof,
	expectedValidatorCount int,
	expectedOwnerAddress common.Address,
	expectedOwnerNonce uint64,
	expectedWithdrawAddress common.Address,
	network crypto.Network,
) error {
	return validateResults(allDepositData, allKeyshares, allProofs, expectedValidatorCount, expectedOwnerAddress, expectedOwnerNonce,
		expectedWithdrawAddress, &network)
}

// sharePoPResultsNetwork returns the deployment that every item of a v2.0.0 file records, which must
// be expected when it is given.
func sharePoPResultsNetwork(allKeyshares *wire.KeySharesCLI, expected *crypto.Network) (crypto.Network, error) {
	var network crypto.Network
	for i, item := range allKeyshares.Shares {
		n, err := crypto.SharePoPKeysharesNetwork(item)
		if err != nil {
			return crypto.Network{}, fmt.Errorf("err validating keyshares data of validator %d: %w", i, err)
		}
		if i == 0 {
			network = n
		} else if n.Name != network.Name {
			return crypto.Network{}, fmt.Errorf("%w: validator %d is on %s, validator 0 on %s", crypto.ErrKeysharesNetwork, i, n.Name, network.Name)
		}
	}
	if expected != nil && (network.Name != expected.Name || network.ChainID != expected.ChainID || network.ContractAddress != expected.ContractAddress) {
		return crypto.Network{}, fmt.Errorf("%w: the keyshares record %s, the ceremony ran on %s", crypto.ErrKeysharesNetwork, network.Name, expected.Name)
	}
	return network, nil
}

func validateResults(
	allDepositData []*wire.DepositDataCLI,
	allKeyshares *wire.KeySharesCLI,
	allProofs [][]*wire.SignedProof,
	expectedValidatorCount int,
	expectedOwnerAddress common.Address,
	expectedOwnerNonce uint64,
	expectedWithdrawAddress common.Address,
	expectedNetwork *crypto.Network,
) error {
	if expectedValidatorCount < 1 {
		return fmt.Errorf("validator count is less than 1")
	}

	// check len or files
	if len(allDepositData) != len(allKeyshares.Shares) || len(allDepositData) != len(allProofs) {
		return fmt.Errorf("inconsistent number of entries in deposit-data, keyshares and proofs")
	}
	if len(allDepositData) != expectedValidatorCount {
		return fmt.Errorf("unexpected number of validators: %d", len(allDepositData))
	}
	if expectedWithdrawAddress == (common.Address{}) {
		return fmt.Errorf("withdraw address is empty")
	}
	if err := checkValidatorsCorrectAtDeposits(allDepositData); err != nil {
		return err
	}

	// check if all keyshares doesn't have same pub key
	pubkeys := map[string]struct{}{}
	for _, share := range allKeyshares.Shares {
		if _, ok := pubkeys[share.Payload.PublicKey]; ok {
			return fmt.Errorf("duplicate validator public key in keyshares")
		}
		pubkeys[share.Payload.PublicKey] = struct{}{}
	}

	layout, err := wire.KeysharesVersionLayout(allKeyshares.Version)
	if err != nil {
		return fmt.Errorf("err validating keyshares data %w", err)
	}
	var network crypto.Network
	switch {
	case layout == wire.SharePoPLayout:
		if network, err = sharePoPResultsNetwork(allKeyshares, expectedNetwork); err != nil {
			return err
		}
	case expectedNetwork != nil:
		return fmt.Errorf("err validating keyshares data: keyshares file version %q has no share proofs, want %q", allKeyshares.Version,
			wire.KeysharesVersionV200)
	}

	// validate crypto and make sure validator correct everywhere
	nonce := expectedOwnerNonce
	for i := 0; i < expectedValidatorCount; i++ {
		// make sure fields are same across files
		keyshares := allKeyshares.Shares[i]
		depositData := allDepositData[i]
		proofs := allProofs[i]
		if depositData.PubKey != strings.TrimPrefix(keyshares.Payload.PublicKey, "0x") {
			return fmt.Errorf("validator doesnt match: %s in deposit-data, %s in keyshares", depositData.PubKey, strings.TrimPrefix(keyshares.Payload.PublicKey, "0x"))
		}
		withdrawCreds, err := hex.DecodeString(depositData.WithdrawalCredentials)
		if err != nil {
			return fmt.Errorf("decode withdrawal credentials: %w", err)
		}
		if err := spec_crypto.ValidateWithdrawalCredentials(withdrawCreds); err != nil {
			return fmt.Errorf("invalid withdrawal credentials in deposit data: %w", err)
		}
		expectedCreds := spec_crypto.WithdrawalCredentials(withdrawCreds[0], expectedWithdrawAddress)
		if err := crypto.ValidateDepositDataCLI(depositData, expectedCreds); err != nil {
			return fmt.Errorf("err validating deposit data %w", err)
		}
		soloKeyshares := &wire.KeySharesCLI{
			CreatedAt: allKeyshares.CreatedAt,
			Version:   allKeyshares.Version,
			Shares:    []*wire.Data{keyshares},
		}
		if layout == wire.SharePoPLayout {
			err = crypto.ValidateSharePoPKeysharesCLI(soloKeyshares, keyshares.ShareData.Operators, expectedOwnerAddress, nonce, depositData.PubKey, network)
		} else {
			err = ValidateKeyshare(soloKeyshares, depositData.PubKey, expectedOwnerAddress.Hex(), nonce)
		}
		if err != nil {
			return fmt.Errorf("err validating keyshares data %w", err)
		}
		err = ValidateSignedProofs(soloKeyshares, proofs)
		if err != nil {
			return fmt.Errorf("err validating proofs %w", err)
		}
		nonce++
	}
	return nil
}

func checkValidatorsCorrectAtDeposits(depositDataArr []*wire.DepositDataCLI) error {
	pubkeys := map[string]struct{}{}
	for _, dep := range depositDataArr {
		if _, ok := pubkeys[dep.PubKey]; ok {
			return fmt.Errorf("duplicate validator public key")
		}
		pubkeys[dep.PubKey] = struct{}{}
	}
	return nil
}

// ValidateSignedProofs checks each operator's signed proof against the keyshares item: the proof
// carries exactly that operator's 256 ciphertext bytes and share public key of the shares data, in
// either layout.
func ValidateSignedProofs(keyshare *wire.KeySharesCLI, proofs []*wire.SignedProof) error {
	if len(keyshare.Shares) == 0 {
		return fmt.Errorf("keyshares file holds no items")
	}
	if len(proofs) != len(keyshare.Shares[0].ShareData.Operators) {
		return fmt.Errorf("number of proofs %d does not match operator count %d", len(proofs), len(keyshare.Shares[0].ShareData.Operators))
	}
	for i := 0; i < len(keyshare.Shares[0].ShareData.Operators); i++ {
		// compare fields
		valShares, err := hex.DecodeString(strings.TrimPrefix(keyshare.Shares[0].ShareData.PublicKey, "0x"))
		if err != nil {
			return err
		}
		if !bytes.Equal(valShares, proofs[i].Proof.ValidatorPubKey) {
			return fmt.Errorf("validator doesn't match: %x in proof, %x in keyshares", proofs[i].Proof.ValidatorPubKey, valShares)
		}
		owner, err := hex.DecodeString(strings.TrimPrefix(keyshare.Shares[0].ShareData.OwnerAddress, "0x"))
		if err != nil {
			return err
		}
		if !bytes.Equal(owner, proofs[i].Proof.Owner[:]) {
			return fmt.Errorf("validator public key at proof doesnt match validator public key at keyshares")
		}

		sharesData, err := hex.DecodeString(strings.TrimPrefix(keyshare.Shares[0].Payload.SharesData, "0x"))
		if err != nil {
			return fmt.Errorf("cant decode enc shares %w", err)
		}
		encShare, err := getEncryptedShareFromSharesdata(sharesData, keyshare.Shares[0].ShareData.Operators, keyshare.Shares[0].ShareData.Operators[i].ID)
		if err != nil {
			return fmt.Errorf("cant get enc shares from shares data %w", err)
		}
		if !bytes.Equal(encShare, proofs[i].Proof.EncryptedShare) {
			return fmt.Errorf("encrypted share doesnt match it at proof")
		}
		sharePub, err := getSharePubKeyFromSharesdata(sharesData, keyshare.Shares[0].ShareData.Operators, keyshare.Shares[0].ShareData.Operators[i].ID)
		if err != nil {
			return fmt.Errorf("cant get share pub key from shares data %w", err)
		}
		if !bytes.Equal(sharePub, proofs[i].Proof.SharePubKey) {
			return fmt.Errorf("encrypted share doesnt match it at proof")
		}
		// validate proof
		if err := spec.ValidateCeremonyProof(valShares, keyshare.Shares[0].ShareData.Operators[i], proofs[i].SignedProof); err != nil {
			return err
		}
	}
	return nil
}

// ValidateKeyshare checks the items of a keyshares file. A v1.1.0 or v1.2.0 file is checked as
// before, with σ over the owner nonce modulo 2^16; a v2.0.0 file of one item is checked on the
// deployment it records.
func ValidateKeyshare(keyshare *wire.KeySharesCLI, expectedValidatorPubkey, expectedOwnerAddress string, expectedOwnerNonce uint64) error {
	layout, err := wire.KeysharesVersionLayout(keyshare.Version)
	if err != nil {
		return err
	}
	if layout == wire.SharePoPLayout {
		if len(keyshare.Shares) != 1 {
			return fmt.Errorf("keyshares file version %q of one validator must hold exactly one item, it holds %d", keyshare.Version, len(keyshare.Shares))
		}
		return crypto.ValidateKeysharesCLI(keyshare, keyshare.Shares[0].ShareData.Operators, common.HexToAddress(expectedOwnerAddress),
			expectedOwnerNonce, expectedValidatorPubkey)
	}
	if keyshare.CreatedAt.String() == "" {
		return fmt.Errorf("keyshares creation time is empty")
	}
	for _, share := range keyshare.Shares {
		if share.ShareData.ChainID != nil || share.ShareData.ContractAddress != nil {
			return fmt.Errorf("%w: version %q", crypto.ErrKeysharesDomainInLegacyItem, keyshare.Version)
		}
		if !spec.UniqueAndOrderedOperators(share.ShareData.Operators) {
			return fmt.Errorf("operators not unique or not ordered")
		}

		if share.ShareData.OwnerAddress != expectedOwnerAddress {
			return fmt.Errorf("incorrect keyshares owner address")
		}
		if share.ShareData.OwnerNonce != expectedOwnerNonce {
			return fmt.Errorf("incorrect keyshares owner nonce")
		}

		// make sure operators are sorted by ID
		sorted := sort.SliceIsSorted(share.Payload.OperatorIDs, func(p, q int) bool {
			return share.Payload.OperatorIDs[p] < share.Payload.OperatorIDs[q]
		})
		if !sorted {
			return fmt.Errorf("slice is not sorted")
		}

		if len(share.Payload.OperatorIDs) != len(share.ShareData.Operators) {
			return fmt.Errorf("operators len and operator ids len are not equal")
		}

		for i := range share.ShareData.Operators {
			if share.ShareData.Operators[i].ID != share.Payload.OperatorIDs[i] {
				return fmt.Errorf("operator id and payload operator ids are not equal")
			}
		}

		// check validator public key
		validatorPublicKey, err := hex.DecodeString(strings.TrimPrefix(share.ShareData.PublicKey, "0x"))
		if err != nil {
			return fmt.Errorf("cant decode validator pub key %w", err)
		}
		if "0x"+expectedValidatorPubkey != share.ShareData.PublicKey {
			return fmt.Errorf("incorrect keyshares validator pub key")
		}
		if "0x"+expectedValidatorPubkey != share.Payload.PublicKey {
			return fmt.Errorf("incorrect keyshares payload validator pub key")
		}

		// 7. check encrypted shares data
		sharesData, err := hex.DecodeString(strings.TrimPrefix(share.Payload.SharesData, "0x"))
		if err != nil {
			return fmt.Errorf("cant decode enc shares %w", err)
		}
		operatorCount := len(share.ShareData.Operators)
		signatureOffset := phase0.SignatureLength
		pubKeysOffset := phase0.PublicKeyLength*operatorCount + signatureOffset
		sharesExpectedLength := crypto.EncryptedKeyLength*operatorCount + pubKeysOffset
		if len(sharesData) != sharesExpectedLength {
			if operatorCount > 0 && len(sharesData) == spec_crypto.SharePoPSharesDataLength(operatorCount) {
				return fmt.Errorf("%w: shares data len is not correct for version %q", crypto.ErrSharesDataLayout, keyshare.Version)
			}
			return fmt.Errorf("shares data len is not correct")
		}
		signature := sharesData[:signatureOffset]
		err = crypto.VerifyOwnerNonceSignature(signature, common.HexToAddress(share.ShareData.OwnerAddress), validatorPublicKey, share.ShareData.OwnerNonce)
		if err != nil {
			return fmt.Errorf("owner+nonce signature is invalid at keyshares json %w", err)
		}

		// 8. reconstruct validator pub key from shares pub keys
		if err := crypto.VerifyValidatorAtSharesData(share.Payload.OperatorIDs, sharesData, validatorPublicKey); err != nil {
			return err
		}
	}
	return nil
}

// operatorPosition returns the position of operatorID among operators after checking that keyShares
// has one of the two layouts for that many operators.
func operatorPosition(keyShares []byte, operators []*spec.Operator, operatorID uint64) (int, error) {
	if _, err := crypto.SharesDataLayout(keyShares, len(operators)); err != nil {
		return 0, fmt.Errorf("GetSecretShareFromSharesData: %w", err)
	}
	for i, op := range operators {
		if operatorID == op.ID {
			return i, nil
		}
	}
	return 0, fmt.Errorf("GetSecretShareFromSharesData: operator not found among old operators: %d", operatorID)
}

// getEncryptedShareFromSharesdata returns the 256 ciphertext bytes of operatorID, read at their fixed
// offset in either layout.
func getEncryptedShareFromSharesdata(keyShares []byte, operators []*spec.Operator, operatorID uint64) ([]byte, error) {
	position, err := operatorPosition(keyShares, operators, operatorID)
	if err != nil {
		return nil, err
	}
	start := phase0.SignatureLength + phase0.PublicKeyLength*len(operators) + crypto.EncryptedKeyLength*position
	return keyShares[start : start+crypto.EncryptedKeyLength], nil
}

// getSharePubKeyFromSharesdata returns the share public key of operatorID, read at its fixed offset in
// either layout.
func getSharePubKeyFromSharesdata(keyShares []byte, operators []*spec.Operator, operatorID uint64) ([]byte, error) {
	position, err := operatorPosition(keyShares, operators, operatorID)
	if err != nil {
		return nil, err
	}
	start := phase0.SignatureLength + phase0.PublicKeyLength*position
	return keyShares[start : start+phase0.PublicKeyLength], nil
}
