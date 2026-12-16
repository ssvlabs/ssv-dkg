package crypto

import (
	"bytes"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/drand/kyber"
	kyber_bls12381 "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/share"
	"github.com/ethereum/go-ethereum/common"
	"github.com/herumi/bls-eth-go-binary/bls"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
)

var (
	// ErrSharesDataLength reports shares data whose length is neither layout's for its operator count.
	ErrSharesDataLength = errors.New("shares data length matches no layout")
	// ErrSharesDataLayout reports shares data in the other layout than the one its file version has.
	ErrSharesDataLayout = errors.New("shares data layout does not match the keyshares file version")
	// ErrKeysharesDomainMissing reports a v2.0.0 item without its chain ID or contract address.
	ErrKeysharesDomainMissing = errors.New("keyshares item has no chainId or contractAddress")
	// ErrKeysharesDomainInLegacyItem reports a v1.1.0 or v1.2.0 item that records a chain ID or a
	// contract address.
	ErrKeysharesDomainInLegacyItem = errors.New("keyshares item records chainId or contractAddress, which its version does not have")
	// ErrKeysharesNetwork reports an item whose chain ID and contract address are not an enabled
	// deployment, or not the expected one.
	ErrKeysharesNetwork = errors.New("keyshares item deployment is not accepted")
	// ErrKeysharesFormat reports malformed text in a v2.0.0 item.
	ErrKeysharesFormat = errors.New("malformed keyshares item")
	// ErrKeysharesMismatch reports a v2.0.0 item value that differs from the expected one or from
	// the same value recorded elsewhere in the item.
	ErrKeysharesMismatch = errors.New("keyshares item does not match")
)

// SharesDataLayout returns the layout of shares data for n operators, decided by its length alone:
// 96 + 304n bytes without share proofs, 96 + 400n bytes with them.
func SharesDataLayout(sharesData []byte, n int) (wire.SharesDataLayout, error) {
	if n <= 0 {
		return 0, fmt.Errorf("%w: invalid operator count %d", ErrSharesDataLength, n)
	}
	switch len(sharesData) {
	case spec_crypto.LegacySharesDataLength(n):
		return wire.LegacyLayout, nil
	case spec_crypto.SharePoPSharesDataLength(n):
		return wire.SharePoPLayout, nil
	default:
		return 0, fmt.Errorf("%w: %d bytes for %d operators, want %d without share proofs or %d with them", ErrSharesDataLength,
			len(sharesData), n, spec_crypto.LegacySharesDataLength(n), spec_crypto.SharePoPSharesDataLength(n))
	}
}

// SharePoPKeysharesNetwork returns the enabled deployment that a v2.0.0 item's chain ID and contract
// address name. Only table entries this version supports are accepted.
func SharePoPKeysharesNetwork(item *wire.Data) (Network, error) {
	if item == nil {
		return Network{}, fmt.Errorf("keyshares item is missing")
	}
	sd := item.ShareData
	if sd.ChainID == nil || sd.ContractAddress == nil {
		var missing []string
		if sd.ChainID == nil {
			missing = append(missing, "chainId")
		}
		if sd.ContractAddress == nil {
			missing = append(missing, "contractAddress")
		}
		return Network{}, fmt.Errorf("%w: missing %s", ErrKeysharesDomainMissing, strings.Join(missing, " and "))
	}
	for _, n := range KnownNetworks() {
		if n.Supported && n.ChainID == *sd.ChainID && n.ContractAddress == *sd.ContractAddress {
			return n, nil
		}
	}
	return Network{}, fmt.Errorf("%w: chain ID %d, contract %s is not an enabled deployment", ErrKeysharesNetwork,
		*sd.ChainID, sd.ContractAddress.Hex())
}

// ValidateKeysharesCLI checks a keyshares file of one validator against the ceremony it must come
// from. The file version decides the layout: v1.1.0 and v1.2.0 items are checked as before (with σ
// over the owner nonce modulo 2^16); a v2.0.0 item is checked on the deployment it records.
func ValidateKeysharesCLI(ks *wire.KeySharesCLI, operators []*spec.Operator, owner [20]byte, nonce uint64, valPub string) error {
	layout, err := wire.KeysharesVersionLayout(ks.Version)
	if err != nil {
		return err
	}
	if layout == wire.SharePoPLayout {
		return validateSharePoPKeyshares(ks, operators, owner, nonce, valPub, nil)
	}
	return validateLegacyKeyshares(ks, operators, owner, nonce, valPub)
}

// ValidateSharePoPKeysharesCLI checks a v2.0.0 keyshares file of one validator against the ceremony
// it must come from, which ran on network.
func ValidateSharePoPKeysharesCLI(ks *wire.KeySharesCLI, operators []*spec.Operator, owner [20]byte, nonce uint64, valPub string, network Network) error {
	layout, err := wire.KeysharesVersionLayout(ks.Version)
	if err != nil {
		return err
	}
	if layout != wire.SharePoPLayout {
		return fmt.Errorf("keyshares file version %q has no share proofs, want %q", ks.Version, wire.KeysharesVersionV200)
	}
	return validateSharePoPKeyshares(ks, operators, owner, nonce, valPub, &network)
}

func validateSharePoPKeyshares(ks *wire.KeySharesCLI, operators []*spec.Operator, owner [20]byte, nonce uint64, valPub string, expected *Network) error {
	if len(ks.Shares) != 1 {
		return fmt.Errorf("keyshares file version %q of one validator must hold exactly one item, it holds %d", ks.Version, len(ks.Shares))
	}
	item := ks.Shares[0]
	sd, p := &item.ShareData, &item.Payload

	// The recorded deployment.
	network, err := SharePoPKeysharesNetwork(item)
	if err != nil {
		return err
	}
	if expected != nil && (network.Name != expected.Name || network.ChainID != expected.ChainID || network.ContractAddress != expected.ContractAddress) {
		return fmt.Errorf("%w: the item records %s (chain ID %d, contract %s), the ceremony ran on %s", ErrKeysharesNetwork,
			network.Name, network.ChainID, network.ContractAddress.Hex(), expected.Name)
	}

	// The owner, the nonce and the validator key, as written.
	if want := common.Address(owner).Hex(); sd.OwnerAddress != want {
		return fmt.Errorf("%w: owner %q, want %q", ErrKeysharesMismatch, sd.OwnerAddress, want)
	}
	if sd.OwnerNonce != nonce {
		return fmt.Errorf("%w: owner nonce %d, want %d", ErrKeysharesMismatch, sd.OwnerNonce, nonce)
	}
	wantPK := "0x" + valPub
	if sd.PublicKey != wantPK {
		return fmt.Errorf("%w: data public key %q, want %q", ErrKeysharesMismatch, sd.PublicKey, wantPK)
	}
	if p.PublicKey != wantPK {
		return fmt.Errorf("%w: payload public key %q, want %q", ErrKeysharesMismatch, p.PublicKey, wantPK)
	}

	// The operators, in the item's data and payload and in the ceremony.
	if sd.Operators == nil {
		return fmt.Errorf("%w: the item lists no operators", ErrKeysharesMismatch)
	}
	if len(sd.Operators) != len(operators) || len(p.OperatorIDs) != len(operators) {
		return fmt.Errorf("%w: %d operators in data and %d operator IDs in payload, want %d", ErrKeysharesMismatch,
			len(sd.Operators), len(p.OperatorIDs), len(operators))
	}
	for i, op := range operators {
		got := sd.Operators[i]
		if got == nil || got.ID != op.ID || !bytes.Equal(got.PubKey, op.PubKey) {
			return fmt.Errorf("%w: operator %d of the data is not operator %d of the ceremony", ErrKeysharesMismatch, i, op.ID)
		}
		if p.OperatorIDs[i] != op.ID {
			return fmt.Errorf("%w: operator ID %d of the payload is %d, want %d", ErrKeysharesMismatch, i, p.OperatorIDs[i], op.ID)
		}
	}
	for i := 1; i < len(p.OperatorIDs); i++ {
		if p.OperatorIDs[i-1] >= p.OperatorIDs[i] {
			return fmt.Errorf("operator IDs are not in strictly ascending order: %v", p.OperatorIDs)
		}
	}

	// The bytes.
	validatorPK, err := hex.DecodeString(valPub)
	if err != nil {
		return fmt.Errorf("%w: validator public key: %w", ErrKeysharesFormat, err)
	}
	sharesData, err := decodePrefixedHex(p.SharesData)
	if err != nil {
		return fmt.Errorf("%w: sharesData: %w", ErrKeysharesFormat, err)
	}
	err = spec_crypto.VerifySharePoPSharesData(sharesData, p.OperatorIDs, spec_crypto.SharePoPRegistration{
		ChainID:         network.ChainID,
		Contract:        network.ContractAddress,
		Owner:           owner,
		Nonce:           sd.OwnerNonce,
		ValidatorPubKey: validatorPK,
	})
	if err != nil {
		err = WithoutReconstructionOperator(err)
		if l, lerr := SharesDataLayout(sharesData, len(p.OperatorIDs)); lerr == nil && l == wire.LegacyLayout {
			return fmt.Errorf("%w: %w", ErrSharesDataLayout, err)
		}
		return err
	}
	return nil
}

// WithoutReconstructionOperator removes the operator from a failure at the reconstruction step and
// keeps its step and cause. The share keys alone do not show which of them is wrong: a wrong key
// among the first t-1, which the check interpolates from, makes the first key after them fail.
func WithoutReconstructionOperator(err error) error {
	var spe *spec_crypto.SharePoPError
	if errors.As(err, &spe) && spe.Step == spec_crypto.SharePoPStepReconstruction && spe.HasOperatorID {
		return &spec_crypto.SharePoPError{Step: spe.Step, Err: spe.Err}
	}
	return err
}

// decodePrefixedHex decodes "0x" followed by an even number of hex digits.
func decodePrefixedHex(s string) ([]byte, error) {
	if !strings.HasPrefix(s, "0x") {
		return nil, fmt.Errorf("want a 0x prefix")
	}
	return hex.DecodeString(s[2:])
}

func validateLegacyKeyshares(ks *wire.KeySharesCLI, operators []*spec.Operator, owner [20]byte, nonce uint64, valPub string) error {
	if len(ks.Shares) == 0 {
		return fmt.Errorf("keyshares file holds no items")
	}
	if sd := ks.Shares[0].ShareData; sd.ChainID != nil || sd.ContractAddress != nil {
		return fmt.Errorf("%w: version %q", ErrKeysharesDomainInLegacyItem, ks.Version)
	}
	if ks.CreatedAt.String() == "" {
		return fmt.Errorf("keyshares creation time is empty")
	}
	// make sure operators are sorted by ID
	sorted := sort.SliceIsSorted(ks.Shares[0].Payload.OperatorIDs, func(p, q int) bool {
		return ks.Shares[0].Payload.OperatorIDs[p] < ks.Shares[0].Payload.OperatorIDs[q]
	})
	if !sorted {
		return fmt.Errorf("slice is not sorted")
	}
	// 1. check operators at json
	for i, op := range ks.Shares[0].ShareData.Operators {
		if op.ID != operators[i].ID || !bytes.Equal(op.PubKey, operators[i].PubKey) {
			return fmt.Errorf("incorrect keyshares operators")
		}
	}
	// 2. check owner address is correct
	if common.HexToAddress(ks.Shares[0].ShareData.OwnerAddress) != owner {
		return fmt.Errorf("incorrect keyshares owner")
	}
	// 3. check nonce is correct
	if ks.Shares[0].ShareData.OwnerNonce != nonce {
		return fmt.Errorf("incorrect keyshares nonce")
	}
	// 4. check validator public key
	validatorPublicKey, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].ShareData.PublicKey, "0x"))
	if err != nil {
		return fmt.Errorf("cant decode validator pub key %w", err)
	}
	if "0x"+valPub != ks.Shares[0].ShareData.PublicKey {
		return fmt.Errorf("incorrect keyshares validator pub key")
	}
	// 5. check operator IDs
	for i, op := range operators {
		if ks.Shares[0].Payload.OperatorIDs[i] != op.ID {
			return fmt.Errorf("incorrect keyshares operator IDs")
		}
	}
	// 6. check validator public key at payload
	if "0x"+valPub != ks.Shares[0].Payload.PublicKey {
		return fmt.Errorf("incorrect keyshares payload validator pub key")
	}
	// 7. check encrypted shares data
	sharesData, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].Payload.SharesData, "0x"))
	if err != nil {
		return fmt.Errorf("cant decode enc shares %w", err)
	}
	operatorCount := len(operators)
	signatureOffset := phase0.SignatureLength
	pubKeysOffset := phase0.PublicKeyLength*operatorCount + signatureOffset
	sharesExpectedLength := EncryptedKeyLength*operatorCount + pubKeysOffset
	if len(sharesData) != sharesExpectedLength {
		if len(sharesData) == spec_crypto.SharePoPSharesDataLength(operatorCount) {
			return fmt.Errorf("%w: shares data len is not correct for version %q", ErrSharesDataLayout, ks.Version)
		}
		return fmt.Errorf("shares data len is not correct")
	}
	signature := sharesData[:signatureOffset]
	err = VerifyOwnerNonceSignature(signature, owner, validatorPublicKey, ks.Shares[0].ShareData.OwnerNonce)
	if err != nil {
		return fmt.Errorf("owner+nonce signature is invalid at keyshares json %w", err)
	}
	// 8. reconstruct validator pub key from shares pub keys
	if err := VerifyValidatorAtSharesData(ks.Shares[0].Payload.OperatorIDs, sharesData, validatorPublicKey); err != nil {
		return err
	}
	return nil
}

func VerifyValidatorAtSharesData(ids []uint64, keyShares, expValPubKey []byte) error {
	// Verify that IDs are unique and ordered.
	if !sort.SliceIsSorted(ids, func(i, j int) bool { return ids[i] < ids[j] }) {
		return fmt.Errorf("operators not ordered")
	}
	for i := 0; i < len(ids)-1; i++ {
		if ids[i] == ids[i+1] {
			return fmt.Errorf("operators not unique")
		}
	}

	pubKeyOffset := phase0.PublicKeyLength * len(ids)
	pubKeysSigOffset := pubKeyOffset + phase0.SignatureLength
	sharesExpectedLength := EncryptedKeyLength*len(ids) + pubKeysSigOffset
	if len(keyShares) != sharesExpectedLength {
		return fmt.Errorf("GetSecretShareFromSharesData: shares data len is not correct, expected %d, actual %d", sharesExpectedLength, len(keyShares))
	}
	pubKeys := utils.SplitBytes(keyShares[phase0.SignatureLength:pubKeysSigOffset], phase0.PublicKeyLength)
	if len(pubKeys) != len(ids) {
		return fmt.Errorf("GetSecretShareFromSharesData: amount of public keys at keyshares slice is wrong: %d", len(pubKeys))
	}
	var sharePublicKeys []*bls.PublicKey
	for i := 0; i < len(ids); i++ {
		// find share pub key

		publicKey := &bls.PublicKey{}
		err := publicKey.Deserialize(pubKeys[i])
		if err != nil {
			return fmt.Errorf("GetSecretShareFromSharesData: cant deserialize public key at keyshares slice: %d", len(pubKeys))
		}
		sharePublicKeys = append(sharePublicKeys, publicKey)
	}
	validatorRecoveredPK, err := spec_crypto.RecoverValidatorPublicKey(ids, sharePublicKeys)
	if err != nil {
		return fmt.Errorf("failed to recover validator public key from shares data: %w", err)
	}
	validatorRecoveredPKBytes := validatorRecoveredPK.Serialize()
	if !bytes.Equal(expValPubKey, validatorRecoveredPKBytes) {
		return fmt.Errorf("validator public key recovered from shares is different: exp %x, got %x", expValPubKey, validatorRecoveredPKBytes)
	}
	return nil
}

func GetPubCommitsFromProofs(operators []*spec.Operator, proofs []*spec.SignedProof, threshold int) ([]kyber.Point, error) {
	suite := kyber_bls12381.NewBLS12381Suite()
	// try to recover commits
	var kyberPubShares []*share.PubShare
	for i, proof := range proofs {
		blsPub := &bls.PublicKey{}
		err := blsPub.Deserialize(proof.Proof.SharePubKey)
		if err != nil {
			return nil, err
		}
		v := suite.G1().Point()
		err = v.UnmarshalBinary(blsPub.Serialize())
		if err != nil {
			return nil, err
		}
		kyberPubshare := &share.PubShare{
			I: int(operators[i].ID - 1), //nolint:gosec // operator IDs are small
			V: v,
		}
		kyberPubShares = append(kyberPubShares, kyberPubshare)
	}
	pubPoly, err := share.RecoverPubPoly(suite.G1(), kyberPubShares, threshold, len(operators))
	if err != nil {
		return nil, err
	}
	_, commits := pubPoly.Info()
	return commits, nil
}

func GetSecretShareFromProofs(proof *spec.SignedProof, opPrivateKey *rsa.PrivateKey, operatorID uint64) (*share.PriShare, error) {
	suite := kyber_bls12381.NewBLS12381Suite()
	secret, err := decryptBLSKeyFromProof(proof, opPrivateKey)
	if err != nil {
		return nil, err
	}
	var kyberPrivShare *share.PriShare
	serialized := secret.Serialize()
	v := suite.G1().Scalar().SetBytes(serialized)
	kyberPrivShare = &share.PriShare{
		I: int(operatorID - 1), //nolint:gosec // operator IDs are small
		V: v,
	}
	return kyberPrivShare, nil
}

func decryptBLSKeyFromProof(proof *spec.SignedProof, opPrivateKey *rsa.PrivateKey) (*bls.SecretKey, error) {
	// try to decrypt private share
	prShare, err := spec_crypto.Decrypt(opPrivateKey, proof.Proof.EncryptedShare)
	if err != nil {
		return nil, err
	}
	secret := &bls.SecretKey{}
	err = secret.SetHexString(string(prShare))
	if err != nil {
		return nil, err
	}
	// get share pub key
	publicKey := &bls.PublicKey{}
	err = publicKey.Deserialize(proof.Proof.SharePubKey)
	if err != nil {
		return nil, fmt.Errorf("cant deserialize public key at proof")
	}
	if !bytes.Equal(publicKey.Serialize(), secret.GetPublicKey().Serialize()) {
		return nil, fmt.Errorf("public key from proof is not equal to operator`s decrypted bls public key")
	}
	return secret, nil
}
