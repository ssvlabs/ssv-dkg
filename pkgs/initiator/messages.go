package initiator

import (
	"bytes"
	"crypto/rsa"
	"errors"
	"fmt"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// standardMessageVerification creates function to verify each participating operator RSA signature for incoming to initiator messages
func standardMessageVerification(ops wire.OperatorsCLI) func(pk *rsa.PublicKey, msg []byte, sig []byte) error {
	return func(pk *rsa.PublicKey, msg []byte, sig []byte) error {
		op := ops.ByPubKey(pk)

		if op == nil {
			encodedPk, _ := spec_crypto.EncodeRSAPublicKey(pk)
			return fmt.Errorf("cant find operator participating at DKG %s", string(encodedPk))
		}

		return spec_crypto.VerifyRSA(pk, msg, sig)
	}
}

// errResponseNotBound reports that an operator's response is not bound to the operator the
// request was sent to.
var errResponseNotBound = errors.New("response is not bound to the operator it was sent to")

// bindToOperator requires a response transport to be signed with the own key of the operator
// the request was sent to, as listed for this ceremony.
func bindToOperator(operatorID uint64, tsp *wire.SignedTransport, ops []*spec.Operator) error {
	var listed *spec.Operator
	for _, op := range ops {
		if op != nil && op.ID == operatorID {
			listed = op
			break
		}
	}
	if listed == nil {
		return fmt.Errorf("operator %d: %w: it is not an operator of this ceremony", operatorID, errResponseNotBound)
	}
	want, err := spec_crypto.ParseRSAPublicKey(listed.PubKey)
	if err != nil {
		return fmt.Errorf("operator %d: failed to parse its RSA key: %w", operatorID, err)
	}
	got, err := spec_crypto.ParseRSAPublicKey(tsp.Signer)
	if err != nil {
		return fmt.Errorf("operator %d: %w: the signer key does not parse: %v", operatorID, errResponseNotBound, err)
	}
	if !want.Equal(got) {
		return fmt.Errorf("operator %d: %w: it is signed with another key", operatorID, errResponseNotBound)
	}
	return nil
}

// verifyMessageSignatures verifies the messages operators returned for one ceremony. Each
// message is keyed by the operator the request was sent to, and must carry the ceremony ID, be
// signed with that operator's own key from the ceremony's operator list, and, when it carries a
// result, name that operator. Anything that uses a response relies on these checks having
// passed, so a refusal names the operator the request was sent to and never the operator the
// response claims to be.
func verifyMessageSignatures(id [24]byte, messages map[uint64][]byte, ops []*spec.Operator, verify VerifyMessageSignatureFunc) error {
	var errs error
	for operatorID, msg := range messages {
		tsp := &wire.SignedTransport{}
		if err := tsp.UnmarshalSSZ(msg); err != nil {
			errString, err := wire.ParseAsError(msg)
			if err != nil {
				return fmt.Errorf("cant parse error message: %w", err)
			}
			errs = errors.Join(errs, fmt.Errorf("%s", errString))
			continue
		}
		signedBytes, err := tsp.Message.MarshalSSZ()
		if err != nil {
			return fmt.Errorf("failed to marshal message: %w", err)
		}
		// Verify that incoming messages have valid DKG ceremony ID
		if !bytes.Equal(id[:], tsp.Message.Identifier[:]) {
			return fmt.Errorf("incoming message has wrong ID, aborting... operator %d, msg ID %x", operatorID, tsp.Message.Identifier[:])
		}
		// The signer must be the operator the request was sent to
		if err := bindToOperator(operatorID, tsp, ops); err != nil {
			return err
		}
		// Verification operator signatures
		pk, err := spec_crypto.ParseRSAPublicKey(tsp.Signer)
		if err != nil {
			return fmt.Errorf("failed to parse RSA key: %w", err)
		}
		if err := verify(pk, signedBytes, tsp.Signature); err != nil {
			return fmt.Errorf("failed to verify RSA signature: %w", err)
		}
		// A result must name the operator the request was sent to
		if tsp.Message.Type == wire.OutputMessageType {
			result := &spec.Result{}
			if err := result.UnmarshalSSZ(tsp.Message.Data); err != nil {
				return fmt.Errorf("operator %d: failed to decode its result: %w", operatorID, err)
			}
			if result.OperatorID != operatorID {
				return fmt.Errorf("operator %d: %w: its result names another operator", operatorID, errResponseNotBound)
			}
		}
	}
	return errs
}

// makeMultipleSignedTransports creates a one combined message from operators with initiator signature
func makeMultipleSignedTransports(privateKey *rsa.PrivateKey, id [24]byte, messages map[uint64][]byte) (*wire.MultipleSignedTransports, error) {
	// We are collecting responses at SendToAll which gives us int(msg)==int(oprators)
	final := &wire.MultipleSignedTransports{
		Identifier: id,
		Messages:   make([]*wire.SignedTransport, len(messages)),
	}
	var allMsgsBytes []byte
	count := 0
	for i, msg := range messages {
		tsp := &wire.SignedTransport{}
		if err := tsp.UnmarshalSSZ(msg); err != nil {
			errString, err := wire.ParseAsError(msg)
			if err != nil {
				return nil, fmt.Errorf("cant parse error message: %w", err)
			}
			return nil, fmt.Errorf("operator %d returned: %s", i, errString)
		}
		// Verify that incoming messages have valid DKG ceremony ID
		if !bytes.Equal(id[:], tsp.Message.Identifier[:]) {
			return nil, fmt.Errorf("incoming message has wrong ID, aborting... operator %d, msg ID %x", i, tsp.Message.Identifier[:])
		}
		final.Messages[count] = tsp
		allMsgsBytes = append(allMsgsBytes, msg...)
		count++
	}
	// sign message by initiator
	sig, err := spec_crypto.SignRSA(privateKey, allMsgsBytes)
	if err != nil {
		return nil, err
	}
	final.Signature = sig
	return final, nil
}
