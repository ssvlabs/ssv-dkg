package initiator

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"
	kyber_bls12381 "github.com/drand/kyber-bls12381"
	kyber_dkg "github.com/drand/kyber/share/dkg"
	"github.com/ethereum/go-ethereum/common"
	"github.com/imroc/req/v3"
	eth2_key_manager_core "github.com/ssvlabs/eth2-key-manager/core"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/consts"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

type VerifyMessageSignatureFunc func(pub *rsa.PublicKey, msg, sig []byte) error

// Initiator main structure for initiator
type Initiator struct {
	Logger                 *zap.Logger                // logger
	Client                 *req.Client                // http client
	Operators              wire.OperatorsCLI          // operators info mapping
	VerifyMessageSignature VerifyMessageSignatureFunc // function to verify signatures of incoming messages
	PrivateKey             *rsa.PrivateKey            // a unique initiator's RSA private key used for signing messages and identity
	Version                []byte
}

// generateSSVKeysharesPayload builds the v2.0.0 keyshares file of one validator around the shares
// data that the ceremony's results were verified to assemble: σ ‖ share keys ‖ encrypted shares ‖
// share proofs, in operator order. The item records the deployment the ceremony ran on.
func (c *Initiator) generateSSVKeysharesPayload(operators []*spec.Operator, dkgResults []*spec.Result, sharesData []byte, owner common.Address, nonce uint64, network crypto.Network) (*wire.KeySharesCLI, error) {
	operatorCount := len(dkgResults)
	sharesExpectedLength := phase0.SignatureLength + (phase0.PublicKeyLength+crypto.EncryptedKeyLength+phase0.SignatureLength)*operatorCount
	if sharesExpectedLength != len(sharesData) {
		return nil, fmt.Errorf("malformed ssv share data: %d bytes, want %d", len(sharesData), sharesExpectedLength)
	}
	operatorIds := make([]uint64, 0, operatorCount)
	for i := 0; i < operatorCount; i++ {
		operatorIds = append(operatorIds, dkgResults[i].OperatorID)
	}
	chainID := network.ChainID
	contract := network.ContractAddress
	data := []*wire.Data{{
		ShareData: wire.ShareData{
			OwnerNonce:      nonce,
			OwnerAddress:    owner.Hex(),
			PublicKey:       "0x" + hex.EncodeToString(dkgResults[0].SignedProof.Proof.ValidatorPubKey),
			Operators:       operators,
			ChainID:         &chainID,
			ContractAddress: &contract,
		},
		Payload: wire.Payload{
			PublicKey:   "0x" + hex.EncodeToString(dkgResults[0].SignedProof.Proof.ValidatorPubKey),
			OperatorIDs: operatorIds,
			SharesData:  "0x" + hex.EncodeToString(sharesData),
		},
	}}

	ks := &wire.KeySharesCLI{}
	ks.Version = wire.KeysharesVersionV200
	ks.Shares = data
	ks.CreatedAt = time.Now().UTC()
	return ks, nil
}

// GenerateAggregatesKeyshares returns the aggregate keyshares file of a batch: a v2.0.0 file of the
// batch's items, unchanged and in order. Every input must be a v2.0.0 file of one validator, and all
// must record the same enabled deployment; legacy files, mixed batches and batches across
// deployments are refused.
func GenerateAggregatesKeyshares(keySharesArr []*wire.KeySharesCLI) (*wire.KeySharesCLI, error) {
	if len(keySharesArr) == 0 {
		return nil, errors.New("no keyshares to aggregate")
	}
	var data []*wire.Data
	var network crypto.Network
	for i, keyShares := range keySharesArr {
		if keyShares == nil {
			return nil, fmt.Errorf("keyshares file %d is missing", i)
		}
		if keyShares.Version != wire.KeysharesVersionV200 {
			return nil, fmt.Errorf("keyshares file %d has version %q; only %q files are aggregated", i, keyShares.Version, wire.KeysharesVersionV200)
		}
		if len(keyShares.Shares) != 1 {
			return nil, fmt.Errorf("keyshares file %d holds %d items, want 1", i, len(keyShares.Shares))
		}
		n, err := crypto.SharePoPKeysharesNetwork(keyShares.Shares[0])
		if err != nil {
			return nil, fmt.Errorf("keyshares file %d: %w", i, err)
		}
		if i == 0 {
			network = n
		} else if n.Name != network.Name || n.ChainID != network.ChainID || n.ContractAddress != network.ContractAddress {
			return nil, fmt.Errorf("%w: keyshares file %d is on %s, file 0 on %s", crypto.ErrKeysharesNetwork, i, n.Name, network.Name)
		}
		data = append(data, keyShares.Shares[0])
	}
	ks := &wire.KeySharesCLI{}
	ks.Version = wire.KeysharesVersionV200
	ks.Shares = data
	ks.CreatedAt = time.Now().UTC()
	return ks, nil
}

// New creates a main initiator structure
func New(operators wire.OperatorsCLI, logger *zap.Logger, ver string, certs []string, tlsInsecure bool) (*Initiator, error) {
	client := req.C()
	if tlsInsecure {
		logger.Warn("Dangerous, not secure!!! No CA certificates provided at 'clientCACertPath'. TLS 'InsecureSkipVerify' is set to true, accepting any TLS certificates authorities.")
		client.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // intentional for dev/testing
	} else if len(certs) > 0 {
		client.SetRootCertsFromFile(certs...)
	}
	// else: Go's default TLS config uses system CA bundle (works on all platforms)
	// Set timeout for operator responses
	client.SetTimeout(30 * time.Second)
	privKey, _, err := spec_crypto.GenerateRSAKeys()
	if err != nil {
		return nil, fmt.Errorf("failed to generate RSA keys: %w", err)
	}
	c := &Initiator{
		Logger:                 logger,
		Client:                 client,
		Operators:              operators,
		PrivateKey:             privKey,
		VerifyMessageSignature: standardMessageVerification(operators),
		Version:                []byte(ver),
	}
	return c, nil
}

// ValidatedOperatorData validates operators information data before starting a DKG ceremony
func ValidatedOperatorData(ids []uint64, operators wire.OperatorsCLI) ([]*spec.Operator, error) {
	if err := utils.ValidateOpsLen(len(ids)); err != nil {
		return nil, err
	}

	ops := make([]*spec.Operator, len(ids))
	opMap := make(map[uint64]struct{})
	for i, id := range ids {
		if id == 0 {
			return nil, errors.New("operator ID cannot be 0")
		}
		op := operators.ByID(id)
		if op == nil {
			return nil, errors.New("operator is not in given operator data list")
		}
		_, exist := opMap[id]
		if exist {
			return nil, errors.New("operators ids should be unique in the list")
		}
		opMap[id] = struct{}{}

		pkBytes, err := spec_crypto.EncodeRSAPublicKey(op.PubKey)
		if err != nil {
			return nil, fmt.Errorf("can't encode public key err: %w", err)
		}
		ops[i] = &spec.Operator{
			ID:     op.ID,
			PubKey: pkBytes,
		}
	}
	sort.SliceIsSorted(ops, func(p, q int) bool {
		return ops[p].ID < ops[q].ID
	})
	return ops, nil
}

// messageFlowHandling main steps of DKG at initiator
func (c *Initiator) initMessageFlowHandling(init *spec.Init, id, instanceID [24]byte, operators []*spec.Operator) ([][]byte, error) {
	c.Logger.Info("phase 1: sending init message to operators")
	exchangeMsgs, errs, err := c.SendInitMsg(id, init, operators)
	if err != nil {
		return nil, err
	}
	// check that all operators replied
	if err := checkThreshold(exchangeMsgs, errs, operators, operators, len(operators)); err != nil {
		return nil, err
	}
	err = verifyMessageSignatures(instanceID, exchangeMsgs, operators, c.VerifyMessageSignature)
	if err != nil {
		return nil, err
	}
	c.Logger.Info("phase 1: ✅ verified operator init responses signatures")
	c.Logger.Info("phase 2: ➡️ sending operator data (exchange messages) required for dkg")
	kyberMsgs, errs, err := c.SendExchangeMsgs(instanceID, exchangeMsgs, operators)
	if err != nil {
		return nil, err
	}
	if err := checkThreshold(kyberMsgs, errs, operators, operators, len(operators)); err != nil {
		return nil, err
	}
	err = verifyMessageSignatures(instanceID, kyberMsgs, operators, c.VerifyMessageSignature)
	if err != nil {
		return nil, err
	}
	c.Logger.Info("phase 2: ✅ verified operator responses (deal messages) signatures")
	c.Logger.Info("phase 3: ➡️ sending deal dkg data to all operators")
	dkgResult, errs, err := c.SendKyberMsgs(instanceID, kyberMsgs, operators)
	if err != nil {
		return nil, err
	}
	if err := checkThreshold(dkgResult, errs, operators, operators, len(operators)); err != nil {
		return nil, err
	}
	err = verifyMessageSignatures(instanceID, dkgResult, operators, c.VerifyMessageSignature)
	if err != nil {
		return nil, err
	}
	var finalResults [][]byte
	for _, res := range dkgResult {
		finalResults = append(finalResults, res)
	}
	c.Logger.Info("phase 2: ✅ verified operator dkg results signatures")
	return finalResults, nil
}

func (c *Initiator) ResignMessageFlowHandling(signedResign *wire.SignedResign, id [24]byte, operators []*spec.Operator) ([][][]byte, error) {
	// reqIDtracker is used to track if all ceremony are in the responses in the expected order
	pub, err := spec_crypto.EncodeRSAPublicKey(&c.PrivateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	reqIDs := make([][24]byte, 0)
	for _, msg := range signedResign.Messages {
		msgID, err := utils.GetInstanceIDfromMsg(msg, id, pub)
		if err != nil {
			return nil, err
		}
		reqIDs = append(reqIDs, msgID)
	}
	resignResult, errs, err := c.SendResignMsg(id, signedResign, operators)
	if err != nil {
		return nil, err
	}
	// sanity check
	if err := checkThreshold(resignResult, errs, operators, operators, len(operators)); err != nil {
		return nil, err
	}
	expectedNumOfResponses := len(signedResign.Messages)
	// allResults is a map of operatorID -> [ceremony][response]
	allResults := make(map[uint64][][]byte)
	for operatorID, res := range resignResult {
		allRes, err := utils.UnflattenResponseMsgs(res)
		if err != nil {
			return nil, err
		}
		if len(allRes) != expectedNumOfResponses {
			return nil, fmt.Errorf("operator %d returned %d responses, expected %d", operatorID, len(allRes), expectedNumOfResponses)
		}
		allResults[operatorID] = allRes
	}
	// results is a 3d array of [ceremony][operator][response]
	var results [][][]byte
	for i := 0; i < expectedNumOfResponses; i++ {
		instanceResignResultMap := make(map[uint64][]byte)
		var instanceResignResultArr [][]byte
		for operatorID, res := range allResults {
			instanceResignResultMap[operatorID] = res[i]
			instanceResignResultArr = append(instanceResignResultArr, res[i])
		}
		err = verifyMessageSignatures(reqIDs[i], instanceResignResultMap, operators, c.VerifyMessageSignature)
		if err != nil {
			return nil, fmt.Errorf("failed to verify message signatures for ceremony %d: %w", i, err)
		}
		results = append(results, instanceResignResultArr)
	}
	c.Logger.Info("✅ verified operator response signatures")

	return results, nil
}

func (c *Initiator) ReshareMessageFlowHandling(id [24]byte, signedReshare *wire.SignedReshare) ([][][]byte, error) {
	allOps, err := utils.JoinSets(signedReshare.Messages[0].Reshare.OldOperators, signedReshare.Messages[0].Reshare.NewOperators)
	if err != nil {
		return nil, err
	}
	// participants is the ceremony's operator list that responses are bound against; allOps
	// later drops the operators that failed
	participants := allOps
	pub, err := spec_crypto.EncodeRSAPublicKey(&c.PrivateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	// reqIDtracker is used to track if all ceremony are in the responses in the expected order
	reqIDs := make([][24]byte, 0)
	for _, msg := range signedReshare.Messages {
		msgID, err := utils.GetInstanceIDfromMsg(msg, id, pub)
		if err != nil {
			return nil, err
		}
		reqIDs = append(reqIDs, msgID)
	}
	c.Logger.Info("sending signed reshare message to all operators")
	var initErrs map[uint64]error
	exchangeMsgs, initErrs, err := c.SendReshareMsg(id, signedReshare, allOps)
	if err != nil {
		return nil, err
	}
	if len(initErrs) > 0 {
		allOps = filterOpsWithErrors(allOps, initErrs)
	}
	// check that all new operators and threshold of old operators replied without errors
	if err := checkThreshold(exchangeMsgs, initErrs, signedReshare.Messages[0].Reshare.OldOperators, signedReshare.Messages[0].Reshare.NewOperators, int(signedReshare.Messages[0].Reshare.OldT)); err != nil { //nolint:gosec // threshold is always small
		return nil, err
	}
	numOfCeremonies := len(signedReshare.Messages)
	// allResults is a map of operatorID -> [ceremony][response]
	allResults := make(map[uint64][][]byte)
	for operatorID, res := range exchangeMsgs {
		allRes, err := utils.UnflattenResponseMsgs(res)
		if err != nil {
			return nil, err
		}
		if len(allRes) != numOfCeremonies {
			return nil, fmt.Errorf("operator %d returned %d responses, expected %d", operatorID, len(allRes), numOfCeremonies)
		}
		allResults[operatorID] = allRes
	}
	// Operators have created instances of all ceremonies and sent back all exchange messages to initiator
	c.Logger.Info("received exchange message responses for all ceremonies")
	c.Logger.Info("continuing with all ceremonies one by one")
	// finalResults contains result bytes for each operator for each ceremony
	var finalResults [][][]byte
	for i := 0; i < numOfCeremonies; i++ {
		reqID := reqIDs[i]
		instanceExchangeMsgs := make(map[uint64][]byte)
		for operatorID, res := range allResults {
			instanceExchangeMsgs[operatorID] = res[i]
		}
		err = verifyMessageSignatures(reqID, instanceExchangeMsgs, participants, c.VerifyMessageSignature)
		if err != nil {
			return nil, err
		}
		kyberMsgs, errs, err := c.SendExchangeMsgs(reqID, instanceExchangeMsgs, allOps)
		if err != nil {
			return nil, err
		}
		// merge errors from init phase
		for k, v := range initErrs {
			errs[k] = v
		}
		// check that all new operators and threshold of old operators replied without errors
		if err := checkThreshold(kyberMsgs, errs, signedReshare.Messages[0].Reshare.OldOperators, signedReshare.Messages[0].Reshare.NewOperators, int(signedReshare.Messages[0].Reshare.OldT)); err != nil { //nolint:gosec // threshold is always small
			return nil, err
		}
		err = verifyMessageSignatures(reqID, kyberMsgs, participants, c.VerifyMessageSignature)
		if err != nil {
			return nil, err
		}
		dkgResult, errs, err := c.SendKyberMsgs(reqID, kyberMsgs, signedReshare.Messages[0].Reshare.NewOperators)
		if err != nil {
			return nil, err
		}
		// check that all new operators replied without errors
		if err := checkThreshold(dkgResult, errs, signedReshare.Messages[0].Reshare.NewOperators, signedReshare.Messages[0].Reshare.NewOperators, len(signedReshare.Messages[0].Reshare.NewOperators)); err != nil {
			return nil, err
		}
		for id := range dkgResult {
			c.Logger.Info("DKG Reshare results", zap.Any("id", id))
		}
		err = verifyMessageSignatures(reqID, dkgResult, signedReshare.Messages[0].Reshare.NewOperators, c.VerifyMessageSignature)
		if err != nil {
			return nil, err
		}
		var ceremonyResult [][]byte
		for _, res := range dkgResult {
			ceremonyResult = append(ceremonyResult, res)
		}
		finalResults = append(finalResults, ceremonyResult)
	}
	c.Logger.Info("all ceremonies completed")
	return finalResults, nil
}

func (c *Initiator) StartDKG(id [24]byte, withdrawCreds []byte, ids []uint64, network crypto.Network, owner common.Address, nonce, amount uint64) (*wire.DepositDataCLI, *wire.KeySharesCLI, []*wire.SignedProof, error) {
	if _, err := crypto.NetworkFromMessage(network.ForkVersion(), network.ChainID, [20]byte(network.ContractAddress)); err != nil {
		return nil, nil, nil, err
	}
	ops, err := ValidatedOperatorData(ids, c.Operators)
	if err != nil {
		return nil, nil, nil, err
	}
	instanceIDField := zap.String("Ceremony ID", hex.EncodeToString(id[:]))
	c.Logger.Info("🚀 Starting init dkg ceremony", zap.Uint64s("operator IDs", ids))

	threshold := utils.GetThreshold(ids)
	// make init message
	init := &spec.Init{
		Operators:             ops,
		T:                     uint64(threshold), //nolint:gosec // threshold is always small (max 9)
		WithdrawalCredentials: withdrawCreds,
		Fork:                  network.ForkVersion(),
		Owner:                 owner,
		Nonce:                 nonce,
		Amount:                amount,
		ChainID:               network.ChainID,
		ContractAddress:       [20]byte(network.ContractAddress),
	}
	c.Logger.Info("Outgoing init request fields",
		zap.String("network", hex.EncodeToString(init.Fork[:])),
		zap.String("withdrawal", hex.EncodeToString(init.WithdrawalCredentials)),
		zap.String("owner", hex.EncodeToString(init.Owner[:])),
		zap.Uint64("nonce", init.Nonce),
		zap.Any("operator IDs", ids))
	c.Logger = c.Logger.With(instanceIDField)
	pub, err := spec_crypto.EncodeRSAPublicKey(&c.PrivateKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	instanceID, err := utils.GetInstanceIDfromMsg(init, id, pub)
	if err != nil {
		return nil, nil, nil, err
	}
	dkgResultsBytes, err := c.initMessageFlowHandling(init, id, instanceID, ops)
	if err != nil {
		return nil, nil, nil, err
	}
	return c.CreateCeremonyResults(dkgResultsBytes, instanceID, init.Operators, init.WithdrawalCredentials, nil, init.Fork, init.Owner, init.Nonce, phase0.Gwei(init.Amount), init.ChainID, init.ContractAddress)
}

func (c *Initiator) StartResigning(id [24]byte, signedResign *wire.SignedResign) ([]*wire.DepositDataCLI, []*wire.KeySharesCLI, [][]*wire.SignedProof, error) {
	if len(signedResign.Messages) == 0 {
		return nil, nil, nil, errors.New("no resign messages")
	}
	for i, msg := range signedResign.Messages {
		if msg.Resign == nil {
			return nil, nil, nil, fmt.Errorf("resign message %d is empty", i)
		}
		if _, err := crypto.NetworkFromMessage(msg.Resign.Fork, msg.Resign.ChainID, msg.Resign.ContractAddress); err != nil {
			return nil, nil, nil, fmt.Errorf("resign message %d: %w", i, err)
		}
	}
	pub, err := spec_crypto.EncodeRSAPublicKey(&c.PrivateKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	resignIDMap := make(map[[24]byte]*spec.Resign)
	for _, msg := range signedResign.Messages {
		msgID, err := utils.GetInstanceIDfromMsg(msg, id, pub)
		if err != nil {
			return nil, nil, nil, err
		}
		resignIDMap[msgID] = msg.Resign
	}
	var operatorIDs []uint64
	for _, op := range signedResign.Messages[0].Operators {
		operatorIDs = append(operatorIDs, op.ID)
	}
	c.Logger.Info("🚀 Starting resign dkg ceremony", zap.Uint64s("operator IDs", operatorIDs))
	c.Logger.Info("Outgoing resign request fields",
		zap.String("network", hex.EncodeToString(signedResign.Messages[0].Resign.Fork[:])),
		zap.String("withdrawal", hex.EncodeToString(signedResign.Messages[0].Resign.WithdrawalCredentials)),
		zap.String("owner", hex.EncodeToString(signedResign.Messages[0].Resign.Owner[:])),
		zap.Any("operators IDs", signedResign.Messages[0].Operators),
		zap.String("EIP1271 owner signature", hex.EncodeToString(signedResign.Signature)))
	for _, msg := range signedResign.Messages {
		for _, proof := range msg.Proofs {
			c.Logger.Info("Loaded proof",
				zap.String("ValidatorPubKey", hex.EncodeToString(proof.Proof.ValidatorPubKey)),
				zap.String("Owner", hex.EncodeToString(proof.Proof.Owner[:])),
				zap.String("SharePubKey", hex.EncodeToString(proof.Proof.SharePubKey)),
				zap.String("EncryptedShare", hex.EncodeToString(proof.Proof.EncryptedShare)),
				zap.String("Signature", hex.EncodeToString(proof.Signature)))
		}
	}
	allResults, err := c.ResignMessageFlowHandling(
		signedResign,
		id,
		signedResign.Messages[0].Operators)
	if err != nil {
		return nil, nil, nil, err
	}
	return c.createBulkResults(allResults, signedResign, resignIDMap)
}

// ceremonyOutput is the verified output of one validator's ceremony: the objects returned to the
// caller, decoded from the exact bytes that were verified, and the result message that carries those
// bytes to the operators.
type ceremonyOutput struct {
	depositData *wire.DepositDataCLI
	keyshares   *wire.KeySharesCLI
	proofs      []*wire.SignedProof
	result      *wire.ResultData
}

// CreateCeremonyResults verifies the output of one validator's ceremony and, only when it is valid,
// sends it to the operators to store.
func (c *Initiator) CreateCeremonyResults(
	resultsBytes [][]byte,
	id [24]byte,
	ops []*spec.Operator,
	withdrawalCredentials []byte,
	validatorPK []byte,
	fork [4]byte,
	ownerAddress [20]byte,
	nonce uint64,
	amount phase0.Gwei,
	chainID uint64,
	contract [20]byte,
) (*wire.DepositDataCLI, *wire.KeySharesCLI, []*wire.SignedProof, error) {
	out, err := c.verifyCeremonyResults(resultsBytes, id, ops, withdrawalCredentials, validatorPK, fork, ownerAddress, nonce, amount, chainID, contract)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := c.sendCeremonyOutput(out, id); err != nil {
		return nil, nil, nil, err
	}
	return out.depositData, out.keyshares, out.proofs, nil
}

// sendCeremonyOutput sends a verified output to its committee for storage.
func (c *Initiator) sendCeremonyOutput(out *ceremonyOutput, id [24]byte) error {
	if err := c.sendResult(out.result, out.result.Operators, consts.API_RESULTS_URL, id); err != nil {
		return fmt.Errorf("🤖 Error storing results at operators %w", err)
	}
	return nil
}

// verifyCeremonyResults checks the operators' results of one validator's ceremony, builds its output
// and runs the complete v2.0.0 check on the exact bytes that will be returned, sent, aggregated and
// stored. It sends nothing.
func (c *Initiator) verifyCeremonyResults(
	resultsBytes [][]byte,
	id [24]byte,
	ops []*spec.Operator,
	withdrawalCredentials []byte,
	validatorPK []byte,
	fork [4]byte,
	ownerAddress [20]byte,
	nonce uint64,
	amount phase0.Gwei,
	chainID uint64,
	contract [20]byte,
) (*ceremonyOutput, error) {
	network, err := crypto.NetworkFromMessage(fork, chainID, contract)
	if err != nil {
		return nil, err
	}
	dkgResults, err := c.parseDKGResultsFromBytes(resultsBytes)
	if err != nil {
		return nil, err
	}
	c.Logger.Info("🏁 DKG ceremony completed, validating results...")
	// only for resigning and resharing
	if validatorPK != nil {
		_, _, _, _, err = spec.ValidateResults(
			ops,
			withdrawalCredentials,
			validatorPK,
			fork,
			ownerAddress,
			nonce,
			amount,
			id,
			chainID,
			contract,
			dkgResults)
		if err != nil {
			return nil, crypto.WithoutReconstructionOperator(err)
		}
	}
	depositDataJson, keyshares, sharesData, err := c.processDKGResultResponse(dkgResults, id, ops, withdrawalCredentials, fork, ownerAddress, nonce, amount, chainID, contract, network)
	if err != nil {
		return nil, err
	}
	if validatorPK != nil && depositDataJson.PubKey != hex.EncodeToString(validatorPK) {
		return nil, fmt.Errorf("validator pub key mismatch")
	}
	c.Logger.Info("✅ verified master signature for ssv contract data")
	var proofsArray []*wire.SignedProof
	for _, res := range dkgResults {
		proofsArray = append(proofsArray, &wire.SignedProof{SignedProof: res.SignedProof})
	}
	// The bytes every copy carries.
	depositData, err := json.Marshal(depositDataJson)
	if err != nil {
		return nil, err
	}
	keysharesData, err := json.Marshal(keyshares)
	if err != nil {
		return nil, err
	}
	proofsData, err := json.Marshal(proofsArray)
	if err != nil {
		return nil, err
	}
	out, err := decodeOwnedOutput(depositData, keysharesData, proofsData, sharesData)
	if err != nil {
		return nil, err
	}
	// The complete check on the decoded bytes, as a node and the result writer read them.
	if err := crypto.ValidateDepositDataCLI(out.depositData, withdrawalCredentials); err != nil {
		return nil, err
	}
	_, withdrawAddress := crypto.ParseWithdrawalCredentials(withdrawalCredentials)
	if err := crypto.ValidateSharePoPKeysharesCLI(out.keyshares, ops, ownerAddress, nonce, out.depositData.PubKey, network); err != nil {
		return nil, err
	}
	if err := validator.ValidateSharePoPResults([]*wire.DepositDataCLI{out.depositData}, out.keyshares, [][]*wire.SignedProof{out.proofs}, 1,
		common.Address(ownerAddress), nonce, common.BytesToAddress(withdrawAddress), network); err != nil {
		return nil, err
	}
	out.result = &wire.ResultData{
		Operators:     ops,
		Identifier:    id,
		DepositData:   depositData,
		KeysharesData: keysharesData,
		Proofs:        proofsData,
	}
	return out, nil
}

// decodeOwnedOutput decodes the output from the bytes that carry it, so that the returned objects are
// exactly what those bytes say. Re-encoding each object must give its bytes back, and the decoded
// shares data must be the verified shares data.
func decodeOwnedOutput(depositData, keysharesData, proofsData, sharesData []byte) (*ceremonyOutput, error) {
	out := &ceremonyOutput{}
	if err := json.Unmarshal(depositData, &out.depositData); err != nil {
		return nil, fmt.Errorf("decode own deposit data: %w", err)
	} else if out.depositData == nil {
		return nil, errors.New("decode own deposit data: <nil>")
	}
	if err := json.Unmarshal(keysharesData, &out.keyshares); err != nil {
		return nil, fmt.Errorf("decode own keyshares: %w", err)
	} else if out.keyshares == nil {
		return nil, errors.New("decode own keyshares: <nil>")
	}
	if err := json.Unmarshal(proofsData, &out.proofs); err != nil {
		return nil, fmt.Errorf("decode own proofs: %w", err)
	}
	for _, c := range []struct {
		name  string
		v     any
		bytes []byte
	}{{"deposit data", out.depositData, depositData}, {"keyshares", out.keyshares, keysharesData}, {"proofs", out.proofs, proofsData}} {
		b, err := json.Marshal(c.v)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(b, c.bytes) {
			return nil, fmt.Errorf("own %s do not encode back to the verified bytes", c.name)
		}
	}
	if len(out.keyshares.Shares) != 1 {
		return nil, fmt.Errorf("own keyshares hold %d items, want 1", len(out.keyshares.Shares))
	}
	got, err := hex.DecodeString(strings.TrimPrefix(out.keyshares.Shares[0].Payload.SharesData, "0x"))
	if err != nil || !bytes.Equal(got, sharesData) {
		return nil, fmt.Errorf("own keyshares do not carry the verified shares data")
	}
	return out, nil
}

func (c *Initiator) StartResharing(id [24]byte, signedReshare *wire.SignedReshare) ([]*wire.DepositDataCLI, []*wire.KeySharesCLI, [][]*wire.SignedProof, error) {
	if len(signedReshare.Messages) == 0 {
		return nil, nil, nil, errors.New("no reshare messages")
	}
	for i, msg := range signedReshare.Messages {
		if msg.Reshare == nil {
			return nil, nil, nil, fmt.Errorf("reshare message %d is empty", i)
		}
		if _, err := crypto.NetworkFromMessage(msg.Reshare.Fork, msg.Reshare.ChainID, msg.Reshare.ContractAddress); err != nil {
			return nil, nil, nil, fmt.Errorf("reshare message %d: %w", i, err)
		}
	}
	pub, err := spec_crypto.EncodeRSAPublicKey(&c.PrivateKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}
	reshareIDMap := make(map[[24]byte]*spec.Reshare)
	for _, msg := range signedReshare.Messages {
		msgID, err := utils.GetInstanceIDfromMsg(msg, id, pub)
		if err != nil {
			return nil, nil, nil, err
		}
		reshareIDMap[msgID] = msg.Reshare
	}
	oldOperatorIDs := make([]uint64, 0)
	for _, op := range signedReshare.Messages[0].Reshare.OldOperators {
		oldOperatorIDs = append(oldOperatorIDs, op.ID)
	}
	newOperatorIDs := make([]uint64, 0)
	for _, op := range signedReshare.Messages[0].Reshare.NewOperators {
		newOperatorIDs = append(newOperatorIDs, op.ID)
	}
	c.Logger.Info("🚀 Starting resharing ceremony", zap.Uint64s("old operator IDs", oldOperatorIDs), zap.Uint64s("new operator IDs", newOperatorIDs))
	c.Logger.Info("Outgoing reshare request fields",
		zap.Any("old operator IDs", oldOperatorIDs),
		zap.Any("new operator IDs", newOperatorIDs),
		zap.String("network", hex.EncodeToString(signedReshare.Messages[0].Reshare.Fork[:])),
		zap.String("withdrawal", hex.EncodeToString(signedReshare.Messages[0].Reshare.WithdrawalCredentials)),
		zap.String("owner", hex.EncodeToString(signedReshare.Messages[0].Reshare.Owner[:])),
		zap.String("EIP1271 owner signature", hex.EncodeToString(signedReshare.Signature)))
	resultsBytes, err := c.ReshareMessageFlowHandling(id, signedReshare)
	if err != nil {
		return nil, nil, nil, err
	}
	return c.createBulkResults(resultsBytes, signedReshare, reshareIDMap)
}

// processDKGResultResponseInitial deserializes incoming DKG result messages from operators after successful initiation ceremony
func (c *Initiator) processDKGResultResponse(dkgResults []*spec.Result,
	requestID [24]byte,
	ops []*spec.Operator,
	withdrawalCredentials []byte,
	fork [4]byte,
	ownerAddress [20]byte,
	nonce uint64,
	amount phase0.Gwei,
	chainID uint64,
	contract [20]byte,
	ssvNetwork crypto.Network) (*wire.DepositDataCLI, *wire.KeySharesCLI, []byte, error) {
	// check results sorted by operatorID
	sorted := sort.SliceIsSorted(dkgResults, func(p, q int) bool {
		return dkgResults[p].OperatorID < dkgResults[q].OperatorID
	})
	if !sorted {
		return nil, nil, nil, fmt.Errorf("slice is not sorted")
	}
	validatorPK, err := spec.RecoverValidatorPKFromResults(dkgResults)
	if err != nil {
		return nil, nil, nil, err
	}
	_, depositData, _, sharesData, err := spec.ValidateResults(ops, withdrawalCredentials, validatorPK, fork, ownerAddress, nonce, amount, requestID, chainID, contract, dkgResults)
	if err != nil {
		return nil, nil, nil, crypto.WithoutReconstructionOperator(err)
	}
	network, err := eth2_key_manager_core.NetworkFromForkVersion(fork)
	if err != nil {
		return nil, nil, nil, err
	}
	depositDataJson, err := crypto.BuildDepositDataCLI(network, depositData, wire.DepositCliVersion)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create deposit data json: %w", err)
	}
	c.Logger.Info("✅ deposit data was successfully reconstructed")
	keyshares, err := c.generateSSVKeysharesPayload(ops, dkgResults, sharesData, ownerAddress, nonce, ssvNetwork)
	if err != nil {
		return nil, nil, nil, err
	}
	return depositDataJson, keyshares, sharesData, nil
}

func (c *Initiator) parseDKGResultsFromBytes(responseResult [][]byte) (dkgResults []*spec.Result, finalErr error) {
	for i := 0; i < len(responseResult); i++ {
		msg := responseResult[i]
		tsp := &wire.SignedTransport{}
		if err := tsp.UnmarshalSSZ(msg); err != nil {
			finalErr = errors.Join(finalErr, err)
			continue
		}
		if err := verifyMessageType(tsp, wire.OutputMessageType); err != nil {
			finalErr = errors.Join(finalErr, err)
			continue
		}
		result := &spec.Result{}
		if err := result.UnmarshalSSZ(tsp.Message.Data); err != nil {
			finalErr = errors.Join(finalErr, err)
			continue
		}
		dkgResults = append(dkgResults, result)
	}
	if finalErr != nil {
		return nil, finalErr
	}
	// sort the results by operatorID
	sort.SliceStable(dkgResults, func(i, j int) bool {
		return dkgResults[i].OperatorID < dkgResults[j].OperatorID
	})
	if err := sameValidatorPubKey(dkgResults); err != nil {
		return nil, err
	}
	return dkgResults, nil
}

// sameValidatorPubKey requires that every result carries the same validator public key. A result
// without a key names its operator. When the keys differ, nothing here shows which of them is
// wrong, so the error blames no operator: it lists each key with the operators that sent it.
func sameValidatorPubKey(dkgResults []*spec.Result) error {
	var keys [][]byte
	senders := map[string][]uint64{}
	for _, res := range dkgResults {
		pk := res.SignedProof.Proof.ValidatorPubKey
		if len(pk) == 0 {
			return fmt.Errorf("operator %d sent no validator public key", res.OperatorID)
		}
		if _, ok := senders[string(pk)]; !ok {
			keys = append(keys, pk)
		}
		senders[string(pk)] = append(senders[string(pk)], res.OperatorID)
	}
	if len(keys) <= 1 {
		return nil
	}
	groups := make([]string, 0, len(keys))
	for _, pk := range keys {
		groups = append(groups, fmt.Sprintf("%x from operators %v", pk, senders[string(pk)]))
	}
	return fmt.Errorf("operators sent different validator public keys: %s", strings.Join(groups, "; "))
}

// SendInitMsg sends initial DKG ceremony message to participating operators from initiator
func (c *Initiator) SendInitMsg(id [24]byte, init *spec.Init, operators []*spec.Operator) (results map[uint64][]byte, errs map[uint64]error, err error) {
	signedInitMsgBts, err := c.prepareAndSignMessage(init, wire.InitMessageType, id, c.Version)
	if err != nil {
		return nil, nil, err
	}
	results, errs = c.SendToAll(consts.API_INIT_URL, signedInitMsgBts, operators)
	return results, errs, nil
}

func (c *Initiator) SendResignMsg(id [24]byte, resign *wire.SignedResign, operators []*spec.Operator) (results map[uint64][]byte, errs map[uint64]error, err error) {
	signedResignMsgBts, err := c.prepareAndSignMessage(resign, wire.SignedResignMessageType, id, c.Version)
	if err != nil {
		return nil, nil, err
	}
	results, errs = c.SendToAll(consts.API_RESIGN_URL, signedResignMsgBts, operators)
	return results, errs, nil
}

func (c *Initiator) SendReshareMsg(id [24]byte, reshare *wire.SignedReshare, operators []*spec.Operator) (results map[uint64][]byte, errs map[uint64]error, err error) {
	signedReshareMsgBts, err := c.prepareAndSignMessage(reshare, wire.SignedReshareMessageType, id, c.Version)
	if err != nil {
		return nil, nil, err
	}
	results, errs = c.SendToAll(consts.API_RESHARE_URL, signedReshareMsgBts, operators)
	return results, errs, nil
}

// SendExchangeMsgs sends combined exchange messages to each operator participating in DKG ceremony
func (c *Initiator) SendExchangeMsgs(id [24]byte, exchangeMsgs map[uint64][]byte, operators []*spec.Operator) (results map[uint64][]byte, errs map[uint64]error, err error) {
	mltpl, err := makeMultipleSignedTransports(c.PrivateKey, id, exchangeMsgs)
	if err != nil {
		return nil, nil, err
	}
	mltplbyts, err := mltpl.MarshalSSZ()
	if err != nil {
		return nil, nil, err
	}
	results, errs = c.SendToAll(consts.API_DKG_URL, mltplbyts, operators)
	return results, errs, nil
}

// SendKyberMsgs sends combined kyber messages to each operator participating in DKG ceremony
func (c *Initiator) SendKyberMsgs(id [24]byte, kyberDeals map[uint64][]byte, operators []*spec.Operator) (results map[uint64][]byte, errs map[uint64]error, err error) {
	mltpl2, err := makeMultipleSignedTransports(c.PrivateKey, id, kyberDeals)
	if err != nil {
		return nil, nil, err
	}
	mltpl2byts, err := mltpl2.MarshalSSZ()
	if err != nil {
		return nil, nil, err
	}
	results, errs = c.SendToAll(consts.API_DKG_URL, mltpl2byts, operators)
	return results, errs, nil
}

func (c *Initiator) sendResult(resData *wire.ResultData, operators []*spec.Operator, method string, id [24]byte) error {
	signedMsgBts, err := c.prepareAndSignMessage(resData, wire.ResultMessageType, id, c.Version)
	if err != nil {
		return fmt.Errorf("failed to prepare message: %w", err)
	}
	_, errs := c.SendToAll(method, signedMsgBts, operators)
	if len(errs) != 0 {
		var finalErr error
		for id, err := range errs {
			if err := errors.Join(finalErr, fmt.Errorf("operator %d, error: %w", id, err)); err != nil {
				return fmt.Errorf("failed to join operator errors: %w", err)
			}
		}
		return finalErr
	}
	return nil
}

func (c *Initiator) Ping(ips []string) error {
	resc := make(chan wire.PongResult, len(ips))
	for _, ip := range ips {
		go func(ip string) {
			resdata, err := c.GetAndCollect(wire.OperatorCLI{Addr: ip}, consts.API_HEALTH_CHECK_URL)
			resc <- wire.PongResult{
				IP:     ip,
				Err:    err,
				Result: resdata,
			}
		}(ip)
	}
	for i := 0; i < len(ips); i++ {
		res := <-resc
		err := c.processPongMessage(res)
		if err != nil {
			c.Logger.Error("🔴 operator not healthy: ", zap.Error(err), zap.String("IP", res.IP))
			continue
		}
	}
	return nil
}

func (c *Initiator) prepareAndSignMessage(msg wire.SSZMarshaller, msgType wire.TransportType, identifier [24]byte, v []byte) ([]byte, error) {
	// Marshal the provided message
	marshaledMsg, err := msg.MarshalSSZ()
	if err != nil {
		return nil, err
	}
	pub, err := spec_crypto.EncodeRSAPublicKey(&c.PrivateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	// Create the transport message
	transportMsg := &wire.Transport{
		Type:       msgType,
		Identifier: identifier,
		Data:       marshaledMsg,
		Version:    v,
	}

	// Marshal the transport message
	tssz, err := transportMsg.MarshalSSZ()
	if err != nil {
		return nil, err
	}

	// Sign the message
	sig, err := spec_crypto.SignRSA(c.PrivateKey, tssz)
	if err != nil {
		return nil, err
	}

	// Create and marshal the signed transport message
	signedTransportMsg := &wire.SignedTransport{
		Message:   transportMsg,
		Signer:    pub, // Ensure this value is correctly set as per your application logic
		Signature: sig,
	}
	return signedTransportMsg.MarshalSSZ()
}

func (c *Initiator) processPongMessage(res wire.PongResult) error {
	if res.Err != nil {
		return res.Err
	}
	if len(c.Operators) == 0 {
		return fmt.Errorf("operators list is not provided, can't verify pong identity")
	}
	expectedOperator := c.Operators.ByAddr(res.IP)
	if expectedOperator == nil {
		return fmt.Errorf("operator address %s not found in operators list", res.IP)
	}
	signedPongMsg := &wire.SignedTransport{}
	if err := signedPongMsg.UnmarshalSSZ(res.Result); err != nil {
		if strings.Contains(err.Error(), "incorrect offset") {
			return fmt.Errorf("operator probably of old version, please upgrade: %w", err)
		}
		// in case we received error message, try unmarshall
		errString, parseErr := wire.ParseAsError(res.Result)
		if parseErr != nil {
			return fmt.Errorf("cant parse error message: %w", parseErr)
		}
		return fmt.Errorf("operator returned error: %s", errString)
	}
	// Validate that incoming message is an pong message
	if err := verifyMessageType(signedPongMsg, wire.PongMessageType); err != nil {
		return err
	}
	pong := &wire.Pong{}
	if err := pong.UnmarshalSSZ(signedPongMsg.Message.Data); err != nil {
		return fmt.Errorf("🆘 cant unmarshall pong message, probably old version, please upgrade: %w", err)

	}
	if pong.ID != expectedOperator.ID {
		return fmt.Errorf("operator pong ID %d does not match expected operator ID %d for address %s", pong.ID, expectedOperator.ID, res.IP)
	}
	pongBytes, err := signedPongMsg.Message.MarshalSSZ()
	if err != nil {
		return fmt.Errorf("error marshalling signedPongMsg: %w", err)
	}
	// Verify the pong signature using the operator's known RSA public key (from operators list).
	if err := spec_crypto.VerifyRSA(expectedOperator.PubKey, pongBytes, signedPongMsg.Signature); err != nil {
		return fmt.Errorf("operator sent pong with invalid signature for operator ID %d: %w", expectedOperator.ID, err)
	}
	// Defense-in-depth: verify the pong payload's embedded public key matches the expected key.
	expectedPubKeyBytes, err := spec_crypto.EncodeRSAPublicKey(expectedOperator.PubKey)
	if err != nil {
		return fmt.Errorf("failed to encode expected operator RSA public key for operator ID %d: %w", expectedOperator.ID, err)
	}
	if !bytes.Equal(pong.PubKey, expectedPubKeyBytes) {
		return fmt.Errorf("operator pong payload public key mismatch for operator ID %d", expectedOperator.ID)
	}
	if pong.Multisig {
		if pong.EthClientConnected {
			c.Logger.Info("🟢 operator online and healthy: multisig ready 👌 and connected to ethereum network ⛓️", zap.Uint64("ID", pong.ID), zap.String("IP", res.IP), zap.String("Version", string(signedPongMsg.Message.Version)), zap.String("Public key", string(pong.PubKey)))
		} else {
			c.Logger.Info("🟢 operator online and healthy: multisig ready 👌 but NOT connected to ethereum network 🚫", zap.Uint64("ID", pong.ID), zap.String("IP", res.IP), zap.String("Version", string(signedPongMsg.Message.Version)), zap.String("Public key", string(pong.PubKey)))
		}
	} else {
		c.Logger.Error("🔴 operator online: but NOT multisig ready", zap.Uint64("ID", pong.ID), zap.String("IP", res.IP), zap.String("Version", string(signedPongMsg.Message.Version)), zap.String("Public key", string(pong.PubKey)))
	}
	return nil
}

func (c *Initiator) ConstructReshareMessage(oldOperatorIDs, newOperatorIDs []uint64, validatorPub []byte, network crypto.Network, withdrawCreds []byte, owner common.Address, nonce, amount uint64, proofsData []*spec.SignedProof) (*wire.ReshareMessage, error) {
	if _, err := crypto.NetworkFromMessage(network.ForkVersion(), network.ChainID, [20]byte(network.ContractAddress)); err != nil {
		return nil, err
	}
	if len(proofsData) == 0 {
		return nil, fmt.Errorf("🤖 proofs are empty")
	}
	oldOps, err := ValidatedOperatorData(oldOperatorIDs, c.Operators)
	if err != nil {
		return nil, err
	}
	// validate proofs
	for i, op := range oldOps {
		if err := spec.ValidateCeremonyProof(proofsData[0].Proof.ValidatorPubKey, op, *proofsData[i]); err != nil {
			return nil, err
		}
	}
	newOps, err := ValidatedOperatorData(newOperatorIDs, c.Operators)
	if err != nil {
		return nil, err
	}
	if !spec.UniqueAndOrderedOperators(oldOps) {
		return nil, fmt.Errorf("old operators are not ordered or unique")
	}
	if !spec.UniqueAndOrderedOperators(newOps) {
		return nil, fmt.Errorf("new operators are not ordered or unique")
	}
	// Construct reshare message
	reshare := &spec.Reshare{
		ValidatorPubKey:       validatorPub,
		OldOperators:          oldOps,
		NewOperators:          newOps,
		OldT:                  uint64(len(oldOperatorIDs) - ((len(oldOperatorIDs) - 1) / 3)), //nolint:gosec // operator count is always small
		NewT:                  uint64(len(newOperatorIDs) - ((len(newOperatorIDs) - 1) / 3)), //nolint:gosec // operator count is always small
		Fork:                  network.ForkVersion(),
		WithdrawalCredentials: withdrawCreds,
		Owner:                 owner,
		Nonce:                 nonce,
		Amount:                amount,
		ChainID:               network.ChainID,
		ContractAddress:       [20]byte(network.ContractAddress),
	}
	return &wire.ReshareMessage{
		Reshare: reshare,
		Proofs:  proofsData,
	}, nil
}

func (c *Initiator) ConstructResignMessage(operatorIDs []uint64, validatorPub []byte, network crypto.Network, withdrawCreds []byte, owner common.Address, nonce, amount uint64, proofsData []*spec.SignedProof) (*wire.ResignMessage, error) {
	if _, err := crypto.NetworkFromMessage(network.ForkVersion(), network.ChainID, [20]byte(network.ContractAddress)); err != nil {
		return nil, err
	}
	if len(proofsData) == 0 {
		return nil, fmt.Errorf("🤖 unmarshaled proofs object is empty")
	}
	ops, err := ValidatedOperatorData(operatorIDs, c.Operators)
	if err != nil {
		return nil, err
	}
	// validate proofs
	for i, op := range ops {
		if err := spec.ValidateCeremonyProof(proofsData[0].Proof.ValidatorPubKey, op, *proofsData[i]); err != nil {
			return nil, err
		}
	}
	// create resign message
	resign := spec.Resign{ValidatorPubKey: validatorPub,
		Fork:                  network.ForkVersion(),
		WithdrawalCredentials: withdrawCreds,
		Owner:                 owner,
		Nonce:                 nonce,
		Amount:                amount,
		ChainID:               network.ChainID,
		ContractAddress:       [20]byte(network.ContractAddress)}
	return &wire.ResignMessage{
		Operators: ops,
		Resign:    &resign,
		Proofs:    proofsData,
	}, nil
}

func checkThreshold(responses map[uint64][]byte, errs map[uint64]error, oldOperators, newOperators []*spec.Operator, threshold int) error {
	allOps, err := utils.JoinSets(oldOperators, newOperators)
	if err != nil {
		return err
	}
	if len(responses)+len(errs) != len(allOps) {
		return fmt.Errorf("not enough replies from operators: exp %d, got %d", len(allOps), len(responses)+len(errs))
	}
	// all newly introduced operators should reply
	var finalErr error
	for _, op := range newOperators {
		if err, ok := errs[op.ID]; ok {
			if strings.Contains(err.Error(), "invalid ssz encoding") {
				err = fmt.Errorf("%w, operator probably of old version, please upgrade", err)
			}
			finalErr = errors.Join(finalErr, fmt.Errorf("error: %w", err))
		}
	}
	if finalErr != nil {
		return fmt.Errorf("some new operators returned errors, cant continue: %w", finalErr)
	}
	// we expect threshold of old operator responses
	i := 0
	for _, op := range oldOperators {
		if _, ok := responses[op.ID]; ok {
			i++
		}
	}
	if i < threshold {
		for _, err := range errs {
			finalErr = errors.Join(finalErr, fmt.Errorf("error: %w", err))
		}
		return fmt.Errorf("less than threshold of operators replied: threshold %d, errors %d, %w", threshold, len(errs), finalErr)
	}
	return nil
}

// createBulkResults verifies the output of every validator of a batch before it sends any: one
// validator that fails stops the batch, and nothing is sent to /results for any of them.
func (c *Initiator) createBulkResults(resultsBytes [][][]byte, signedMsg, msgIDMap interface{}) ([]*wire.DepositDataCLI, []*wire.KeySharesCLI, [][]*wire.SignedProof, error) {
	outputs := make([]*ceremonyOutput, 0, len(resultsBytes))
	for _, ceremonyResult := range resultsBytes {
		dkgResults, err := c.parseDKGResultsFromBytes(ceremonyResult)
		if err != nil {
			return nil, nil, nil, err
		}
		if len(dkgResults) == 0 {
			return nil, nil, nil, fmt.Errorf("no results")
		}
		reqID := dkgResults[0].RequestID
		var out *ceremonyOutput
		var expectedValidatorPubKey []byte
		switch signedMsg := signedMsg.(type) {
		case *wire.SignedResign:
			msgIDMap := msgIDMap.(map[[24]byte]*spec.Resign)
			msg, ok := msgIDMap[reqID]
			if !ok {
				return nil, nil, nil, fmt.Errorf("request ID mismatch")
			}
			expectedValidatorPubKey = msg.ValidatorPubKey
			out, err = c.verifyCeremonyResults(ceremonyResult, reqID, signedMsg.Messages[0].Operators, signedMsg.Messages[0].Resign.WithdrawalCredentials, expectedValidatorPubKey, signedMsg.Messages[0].Resign.Fork, signedMsg.Messages[0].Resign.Owner, msg.Nonce, phase0.Gwei(msg.Amount), msg.ChainID, msg.ContractAddress)
			if err != nil {
				return nil, nil, nil, err
			}
		case *wire.SignedReshare:
			msgIDMap := msgIDMap.(map[[24]byte]*spec.Reshare)
			msg, ok := msgIDMap[reqID]
			if !ok {
				return nil, nil, nil, fmt.Errorf("request ID mismatch")
			}
			expectedValidatorPubKey = msg.ValidatorPubKey
			out, err = c.verifyCeremonyResults(ceremonyResult, reqID, signedMsg.Messages[0].Reshare.NewOperators, signedMsg.Messages[0].Reshare.WithdrawalCredentials, expectedValidatorPubKey, signedMsg.Messages[0].Reshare.Fork, signedMsg.Messages[0].Reshare.Owner, msg.Nonce, phase0.Gwei(msg.Amount), msg.ChainID, msg.ContractAddress)
			if err != nil {
				return nil, nil, nil, err
			}
		default:
			return nil, nil, nil, fmt.Errorf("unknown batch message %T", signedMsg)
		}
		for _, res := range dkgResults {
			if !bytes.Equal(res.RequestID[:], reqID[:]) {
				return nil, nil, nil, fmt.Errorf("request ID mismatch")
			}
			if !bytes.Equal(res.SignedProof.Proof.ValidatorPubKey, expectedValidatorPubKey) {
				return nil, nil, nil, fmt.Errorf("validator pub key mismatch")
			}
		}
		outputs = append(outputs, out)
	}
	bulkDepositData := make([]*wire.DepositDataCLI, 0, len(outputs))
	bulkKeyShares := make([]*wire.KeySharesCLI, 0, len(outputs))
	bulkProofs := make([][]*wire.SignedProof, 0, len(outputs))
	for _, out := range outputs {
		if err := c.sendCeremonyOutput(out, out.result.Identifier); err != nil {
			return nil, nil, nil, err
		}
		bulkDepositData = append(bulkDepositData, out.depositData)
		bulkKeyShares = append(bulkKeyShares, out.keyshares)
		bulkProofs = append(bulkProofs, out.proofs)
	}
	return bulkDepositData, bulkKeyShares, bulkProofs, nil
}

func verifyMessageType(tsp *wire.SignedTransport, expectedType wire.TransportType) error {
	if tsp.Message.Type != expectedType {
		if tsp.Message.Type == wire.ErrorMessageType {
			return fmt.Errorf("dkg protocol failed with %s", wire.ParseInitiatorErrorMessage(tsp.Message.Data))
		}
		if tsp.Message.Type == wire.KyberMessageType {
			kyberMsg := &wire.KyberMessage{}
			if err := kyberMsg.UnmarshalSSZ(tsp.Message.Data); err != nil {
				return err
			}
			switch kyberMsg.Type {
			// if we are not in fastsync, we expect only complaints
			case wire.KyberResponseBundleMessageType:
				bundle, err := wire.DecodeResponseBundle(kyberMsg.Data)
				if err != nil {
					return err
				}
				return fmt.Errorf("dkg protocol failed with response complaints: %v", bundle)
			case wire.KyberJustificationBundleMessageType:
				bundle, err := wire.DecodeJustificationBundle(kyberMsg.Data, kyber_bls12381.NewBLS12381Suite().G1().(kyber_dkg.Suite))
				if err != nil {
					return err
				}
				return fmt.Errorf("dkg protocol failed with justification message, which is unexpected: %v", bundle)
			default:
				return fmt.Errorf("received message with wrong type %s ", kyberMsg.Type)
			}
		}
	}
	return nil
}

// The returned slice contains only those operators without errors.
func filterOpsWithErrors(allOps []*spec.Operator, initErrs map[uint64]error) []*spec.Operator {
	filteredOps := make([]*spec.Operator, 0, len(allOps))
	for _, op := range allOps {
		if _, found := initErrs[op.ID]; !found {
			filteredOps = append(filteredOps, op)
		}
	}
	return filteredOps
}
