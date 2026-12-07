package operator

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	kyber_bls12381 "github.com/drand/kyber-bls12381"
	"go.uber.org/zap"

	spec "github.com/ssvlabs/dkg-spec"
	spec_crypto "github.com/ssvlabs/dkg-spec/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/dkg"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// CreateInstance creates a LocalOwner instance with the DKG ceremony ID, that we can identify it later. Initiator public key identifies an initiator for
// new instance. There cant be two instances with the same ID, but one initiator can start several DKG ceremonies.
// The instance is not held by the switch; startInstance creates and holds an admitted instance.
func (s *Switch) CreateInstance(reqID [24]byte, operators []*spec.Operator, message interface{}, initiatorPublicKey *rsa.PublicKey) (Instance, []byte, error) {
	inst, _, resp, err := s.createInstance(reqID, operators, message, initiatorPublicKey)
	if err != nil {
		return nil, nil, err
	}
	return inst, resp, nil
}

// createInstance creates the instance and the ceremony context it is bound to, and returns the
// instance's first response.
func (s *Switch) createInstance(reqID [24]byte, operators []*spec.Operator, message interface{}, initiatorPublicKey *rsa.PublicKey) (*instWrapper, *ceremonyContext, []byte, error) {
	operatorID, err := spec.OperatorIDByPubKey(operators, s.PubKeyBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	// sanity check of operator ID
	if s.OperatorID != operatorID {
		return nil, nil, nil, fmt.Errorf("wrong operator ID: want %d, got %d", s.OperatorID, operatorID)
	}
	network, err := messageNetwork(message)
	if err != nil {
		return nil, nil, nil, err
	}
	ceremony, err := newCeremonyContext(reqID, operatorID, network, message)
	if err != nil {
		return nil, nil, nil, err
	}
	bchan := make(chan []byte, 1)
	broadcast := func(msg []byte) error {
		bchan <- msg
		return nil
	}
	opts := dkg.OwnerOpts{
		Logger:             s.Logger.With(zap.String("instance", hex.EncodeToString(reqID[:]))),
		BroadcastF:         broadcast,
		Signer:             crypto.RSASigner(s.PrivateKey),
		EncryptFunc:        s.Encrypt,
		DecryptFunc:        s.Decrypt,
		Suite:              kyber_bls12381.NewBLS12381Suite(),
		ID:                 operatorID,
		InitiatorPublicKey: initiatorPublicKey,
		OperatorSecretKey:  s.PrivateKey,
		Version:            s.Version,
		Network:            network,
	}
	owner := dkg.New(&opts)
	var resp *wire.Transport
	// wait for exchange msg
	switch msg := message.(type) {
	case *spec.Init:
		resp, err = owner.Init(reqID, msg)
		if err != nil {
			return nil, nil, nil, err
		}
	case *wire.ResignMessage:
		resp, err = owner.Resign(reqID, msg)
		if err != nil {
			return nil, nil, nil, err
		}
	case *wire.ReshareMessage:
		commits, share, err := s.getPublicCommitsAndSecretShare(msg)
		if err != nil {
			return nil, nil, nil, err
		}
		owner.SecretShare = share
		resp, err = owner.Reshare(reqID, msg.Reshare, commits)
		if err != nil {
			return nil, nil, nil, err
		}
	default:
		return nil, nil, nil, fmt.Errorf("cant determine the ceremony message type")
	}
	if err := owner.Broadcast(resp); err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), MaxInstancePhaseTimeout)
	defer cancel()
	select {
	case res, ok := <-bchan:
		if !ok {
			return nil, nil, nil, fmt.Errorf("create instance: response channel closed")
		}
		inst := &instWrapper{owner, initiatorPublicKey, bchan}
		ceremony.recordResponse(res)
		return inst, ceremony, res, nil
	case <-ctx.Done():
		return nil, nil, nil, fmt.Errorf("create instance: timed out waiting for initial response: %w", ctx.Err())
	}
}

// InitInstance creates a LocalOwner instance and DKG public key message (Exchange)
func (s *Switch) InitInstance(reqID [24]byte, initMsg *wire.Transport, initiatorPub, initiatorSignature []byte) ([]byte, error) {
	if !bytes.Equal(initMsg.Version, s.Version) {
		return nil, fmt.Errorf("wrong version: remote %s local %s", initMsg.Version, s.Version)
	}
	s.Logger.Info("🚀 Initializing Init instance")
	init := &spec.Init{}
	if err := init.UnmarshalSSZ(initMsg.Data); err != nil {
		return nil, fmt.Errorf("failed to ssz unmarshal message: probably an upgrade to latest version needed: %w", err)
	}
	if _, err := crypto.NetworkFromMessage(init.Fork, init.ChainID, init.ContractAddress); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := spec.ValidateInitMessage(init); err != nil {
		return nil, err
	}
	// Check that incoming message signature is valid
	initiatorPubKey, err := spec_crypto.ParseRSAPublicKey(initiatorPub)
	if err != nil {
		return nil, fmt.Errorf("init: failed parse initiator public key: %w", err)
	}
	marshalledWireMsg, err := initMsg.MarshalSSZ()
	if err != nil {
		return nil, fmt.Errorf("init: failed to marshal transport message: %w", err)
	}
	err = spec_crypto.VerifyRSA(initiatorPubKey, marshalledWireMsg, initiatorSignature)
	if err != nil {
		return nil, fmt.Errorf("init: initiator signature isn't valid: %w", err)
	}
	s.Logger.Info("✅ init message signature is successfully verified", zap.String("from initiator", fmt.Sprintf("%x", initiatorPubKey.N.Bytes())))
	instanceID, err := utils.GetInstanceIDfromMsg(init, reqID, initiatorPub)
	if err != nil {
		return nil, err
	}
	if err := s.validateInstances(instanceID); err != nil {
		return nil, err
	}
	resp, err := s.startInstance(instanceID, init.Operators, init, initiatorPubKey)
	if err != nil {
		return nil, fmt.Errorf("init: failed to create instance: %w", err)
	}
	return resp, nil
}

// startInstance creates the instance under id, which validateInstances admitted, and holds it
// with its creation time and ceremony context. A creation that fails frees id.
func (s *Switch) startInstance(id InstanceID, operators []*spec.Operator, message interface{}, initiatorPubKey *rsa.PublicKey) ([]byte, error) {
	held := false
	defer func() {
		if !held {
			s.releaseInstance(id)
		}
	}()
	inst, ceremony, resp, err := s.createInstance(id, operators, message, initiatorPubKey)
	if err != nil {
		return nil, err
	}
	s.holdInstance(id, inst, ceremony)
	held = true
	return resp, nil
}

// holdInstance makes a created instance, its creation time and its ceremony context visible
// together, in one critical section, and ends the admission of id.
func (s *Switch) holdInstance(id InstanceID, inst Instance, ceremony *ceremonyContext) {
	s.Mtx.Lock()
	defer s.Mtx.Unlock()
	delete(s.creating, id)
	s.Instances[id] = inst
	s.InstanceInitTime[id] = time.Now()
	if s.ceremonies == nil {
		s.ceremonies = make(map[InstanceID]*boundCeremony)
	}
	s.ceremonies[id] = &boundCeremony{inst: inst, ctx: ceremony}
}

// releaseInstance ends the admission of id after its creation failed; nothing is held under id.
func (s *Switch) releaseInstance(id InstanceID) {
	s.Mtx.Lock()
	defer s.Mtx.Unlock()
	delete(s.creating, id)
}

// cleanInstances removes all instances at Switch
func (s *Switch) cleanInstances() int {
	count := 0
	for id, instime := range s.InstanceInitTime {
		if time.Now().After(instime.Add(MaxInstanceTime)) {
			delete(s.Instances, id)
			delete(s.InstanceInitTime, id)
			delete(s.ceremonies, id)
			count++
		}
	}
	return count
}

// ErrVersionMismatch reports that the initiator and this operator run different protocol
// versions. Exact version equality is a protocol invariant, so this is the one ceremony
// failure reported to the initiator verbatim: it is raised before any ceremony material is
// unmarshalled and its message carries no ceremony data.
var ErrVersionMismatch = errors.New("wrong version")

// ErrNodeChainMismatch reports that a resign or reshare message names a chain other than the one
// this operator's Ethereum node serves.
var ErrNodeChainMismatch = errors.New("message chain ID differs from the node's chain ID")

// ErrBatchMixesDeployments reports that the messages of one resign or reshare batch name
// different deployments. A batch is authorised by one owner signature for one deployment, so it
// is refused whole.
var ErrBatchMixesDeployments = errors.New("batch messages name more than one deployment")

// nodeChainTimeout bounds the chain ID query to the operator's Ethereum node.
const nodeChainTimeout = 10 * time.Second

// messageNetwork returns the enabled network a ceremony message names.
func messageNetwork(message interface{}) (crypto.Network, error) {
	switch msg := message.(type) {
	case *spec.Init:
		return crypto.NetworkFromMessage(msg.Fork, msg.ChainID, msg.ContractAddress)
	case *wire.ResignMessage:
		if msg.Resign == nil {
			return crypto.Network{}, fmt.Errorf("resign message is empty")
		}
		return crypto.NetworkFromMessage(msg.Resign.Fork, msg.Resign.ChainID, msg.Resign.ContractAddress)
	case *wire.ReshareMessage:
		if msg.Reshare == nil {
			return crypto.Network{}, fmt.Errorf("reshare message is empty")
		}
		return crypto.NetworkFromMessage(msg.Reshare.Fork, msg.Reshare.ChainID, msg.Reshare.ContractAddress)
	default:
		return crypto.Network{}, fmt.Errorf("cant determine the ceremony message type")
	}
}

// checkBatchNetworks requires every message of a batch to name the same enabled network and the
// chain this operator's node serves. The node is queried only after every message names that
// one enabled network.
func (s *Switch) checkBatchNetworks(operationType string, messages []interface{}) error {
	networks := make([]crypto.Network, 0, len(messages))
	for i, m := range messages {
		n, err := messageNetwork(m)
		if err != nil {
			return fmt.Errorf("%s: message %d: %w", operationType, i, err)
		}
		networks = append(networks, n)
	}
	for i, n := range networks {
		if n.ForkVersion() != networks[0].ForkVersion() || n.ChainID != networks[0].ChainID || n.ContractAddress != networks[0].ContractAddress {
			return fmt.Errorf("%s: message %d names %s, message 0 names %s: %w", operationType, i, n.Name, networks[0].Name, ErrBatchMixesDeployments)
		}
	}
	chains := make([]uint64, 0, len(networks))
	for _, n := range networks {
		chains = append(chains, n.ChainID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), nodeChainTimeout)
	defer cancel()
	nodeChain, err := s.EthClient.ChainID(ctx)
	if err != nil {
		return fmt.Errorf("%s: failed to get the chain ID of the node: %w", operationType, err)
	}
	for i, c := range chains {
		if !nodeChain.IsUint64() || nodeChain.Uint64() != c {
			return fmt.Errorf("%s: message %d: %w: node chain ID %s, message chain ID %d", operationType, i, ErrNodeChainMismatch, nodeChain.String(), c)
		}
	}
	return nil
}

// HandleInstanceOperation handles both Resign and Reshare operations.
func (s *Switch) HandleInstanceOperation(reqID [24]byte, transportMsg *wire.Transport, initiatorPub, initiatorSignature []byte, operationType string) ([][]byte, error) {
	if !bytes.Equal(transportMsg.Version, s.Version) {
		// The remote version is attacker-controlled and this error is returned unmasked,
		// so it is not echoed back: raw bytes would reach the response body and the
		// operator's console log. The initiator already knows what it sent.
		return nil, fmt.Errorf("%w: operator runs %s", ErrVersionMismatch, s.Version)
	}

	// Check that incoming message signature is valid
	initiatorPubKey, err := spec_crypto.ParseRSAPublicKey(initiatorPub)
	if err != nil {
		return nil, fmt.Errorf("%s: failed to parse initiator public key: %w", operationType, err)
	}
	marshalledWireMsg, err := transportMsg.MarshalSSZ()
	if err != nil {
		return nil, fmt.Errorf("%s: failed to marshal transport message: %w", operationType, err)
	}
	err = spec_crypto.VerifyRSA(initiatorPubKey, marshalledWireMsg, initiatorSignature)
	if err != nil {
		return nil, fmt.Errorf("%s: initiator signature isn't valid: %w", operationType, err)
	}

	s.Logger.Info(fmt.Sprintf("🚀 Handling %s operation", operationType))

	switch operationType {
	case "resign":
		signedResign := &wire.SignedResign{}
		if err := signedResign.UnmarshalSSZ(transportMsg.Data); err != nil {
			return nil, fmt.Errorf("failed to ssz unmarshal message: probably an upgrade to latest version needed: %w", err)
		}
		if len(signedResign.Messages) == 0 {
			return nil, fmt.Errorf("%s: no resign messages", operationType)
		}
		batch := make([]interface{}, 0, len(signedResign.Messages))
		for _, m := range signedResign.Messages {
			batch = append(batch, m)
		}
		if err := s.checkBatchNetworks(operationType, batch); err != nil {
			return nil, err
		}
		hexString, err := utils.GetMessageString(signedResign.Messages)
		if err != nil {
			return nil, err
		}
		s.Logger.Info("Incoming resign request fields",
			zap.String("network", hex.EncodeToString(signedResign.Messages[0].Resign.Fork[:])),
			zap.String("withdrawal", hex.EncodeToString(signedResign.Messages[0].Resign.WithdrawalCredentials)),
			zap.String("owner", hex.EncodeToString(signedResign.Messages[0].Resign.Owner[:])),
			zap.String("resign message hash", hexString),
			zap.String("EIP1271 owner signature", hex.EncodeToString(signedResign.Signature)))

		// the batch is authorised by a single owner signature; that owner is the one
		// the signature is verified against
		owner := signedResign.Messages[0].Resign.Owner
		// verify EIP1271 signature
		hash, err := utils.GetMessageHash(signedResign.Messages)
		if err != nil {
			return nil, fmt.Errorf("%s: failed to create instance: %w", operationType, err)
		}
		if err := spec_crypto.VerifySignedMessageByOwner(
			s.EthClient,
			owner,
			hash,
			signedResign.Signature,
		); err != nil {
			return nil, fmt.Errorf("failed to verify signed message by owner: %w", err)
		}

		s.Logger.Info(fmt.Sprintf("✅ %s eip1271 owner signature is successfully verified", operationType), zap.String("from initiator", fmt.Sprintf("%x", initiatorPubKey.N.Bytes())))

		// every message in the batch must belong to the authorised owner
		for i, instance := range signedResign.Messages {
			if err := checkBatchMessageOwner(owner, instance.Resign.Owner, instance.Proofs, i); err != nil {
				return nil, fmt.Errorf("%s: %w", operationType, err)
			}
		}

		resps := [][]byte{}
		// Run all resign/reshare ceremonies
		for _, instance := range signedResign.Messages {
			resp, err := s.runInstance(reqID, instance, instance.Operators, initiatorPubKey, operationType)
			if err != nil {
				return nil, fmt.Errorf("%s: failed to run instance: %w", operationType, err)
			}
			resps = append(resps, resp)
		}

		return resps, nil

	case "reshare":
		signedReshare := &wire.SignedReshare{}
		if err := signedReshare.UnmarshalSSZ(transportMsg.Data); err != nil {
			return nil, fmt.Errorf("failed to ssz unmarshal message: probably an upgrade to latest version needed: %w", err)
		}
		if len(signedReshare.Messages) == 0 {
			return nil, fmt.Errorf("%s: no reshare messages", operationType)
		}
		batch := make([]interface{}, 0, len(signedReshare.Messages))
		for _, m := range signedReshare.Messages {
			batch = append(batch, m)
		}
		if err := s.checkBatchNetworks(operationType, batch); err != nil {
			return nil, err
		}
		hexString, err := utils.GetMessageString(signedReshare.Messages)
		if err != nil {
			return nil, err
		}
		s.Logger.Info("Incoming reshare request fields",
			zap.Any("old operator IDs", utils.GetOpIDs(signedReshare.Messages[0].Reshare.OldOperators)),
			zap.Any("new operator IDs", utils.GetOpIDs(signedReshare.Messages[0].Reshare.NewOperators)),
			zap.String("network", hex.EncodeToString(signedReshare.Messages[0].Reshare.Fork[:])),
			zap.String("withdrawal", hex.EncodeToString(signedReshare.Messages[0].Reshare.WithdrawalCredentials)),
			zap.String("owner", hex.EncodeToString(signedReshare.Messages[0].Reshare.Owner[:])),
			zap.String("reshare message hash", hexString),
			zap.String("EIP1271 owner signature", hex.EncodeToString(signedReshare.Signature)))

		// the batch is authorised by a single owner signature; that owner is the one
		// the signature is verified against
		owner := signedReshare.Messages[0].Reshare.Owner
		// verify EIP1271 signature
		hash, err := utils.GetMessageHash(signedReshare.Messages)
		if err != nil {
			return nil, fmt.Errorf("%s: failed to create instance: %w", operationType, err)
		}
		if err := spec_crypto.VerifySignedMessageByOwner(
			s.EthClient,
			owner,
			hash,
			signedReshare.Signature,
		); err != nil {
			return nil, fmt.Errorf("failed to verify signed message by owner: %w", err)
		}

		s.Logger.Info(fmt.Sprintf("✅ %s eip1271 owner signature is successfully verified", operationType), zap.String("from initiator", fmt.Sprintf("%x", initiatorPubKey.N.Bytes())))

		// every message in the batch must belong to the authorised owner
		for i, instance := range signedReshare.Messages {
			if err := checkBatchMessageOwner(owner, instance.Reshare.Owner, instance.Proofs, i); err != nil {
				return nil, fmt.Errorf("%s: %w", operationType, err)
			}
		}

		resps := [][]byte{}
		// Run all resign/reshare ceremonies
		for _, instance := range signedReshare.Messages {
			var allOps []*spec.Operator
			allOps = append(allOps, instance.Reshare.OldOperators...)
			allOps = append(allOps, instance.Reshare.NewOperators...)
			resp, err := s.runInstance(reqID, instance, allOps, initiatorPubKey, operationType)
			if err != nil {
				return nil, fmt.Errorf("%s: failed to run instance: %w", operationType, err)
			}
			resps = append(resps, resp)
		}

		return resps, nil

	default:
		return nil, fmt.Errorf("unknown operation type: %s", operationType)
	}
}

// checkBatchMessageOwner verifies that a batch message and every proof it carries
// belong to the owner that authorised the batch.
func checkBatchMessageOwner(authorised, msgOwner [20]byte, proofs []*spec.SignedProof, index int) error {
	if msgOwner != authorised {
		return fmt.Errorf("message %d owner %x is not the authorised owner %x", index, msgOwner, authorised)
	}
	if len(proofs) == 0 {
		return fmt.Errorf("message %d has no proofs", index)
	}
	for j, proof := range proofs {
		if proof.Proof.Owner != authorised {
			return fmt.Errorf("message %d proof %d owner %x is not the authorised owner %x", index, j, proof.Proof.Owner, authorised)
		}
	}
	return nil
}

// validateInstances admits one creation under reqID: it refuses the ID while an instance under it
// is live or being created, replaces an expired one (instance, creation time and ceremony context
// together), and reserves the ID until the creation is held or released. The reservation is not an
// instance: no lookup sees it.
func (s *Switch) validateInstances(reqID InstanceID) error {
	s.Mtx.Lock()
	defer s.Mtx.Unlock()
	l := len(s.Instances) + len(s.creating)
	if l >= MaxInstances {
		cleaned := s.cleanInstances()
		if l-cleaned >= MaxInstances {
			return utils.ErrMaxInstances
		}
	}
	if _, ok := s.creating[reqID]; ok {
		return utils.ErrAlreadyExists
	}
	if _, ok := s.Instances[reqID]; ok {
		tm := s.InstanceInitTime[reqID]
		if time.Now().Before(tm.Add(MaxInstanceTime)) {
			return utils.ErrAlreadyExists
		}
		delete(s.Instances, reqID)
		delete(s.InstanceInitTime, reqID)
		delete(s.ceremonies, reqID)
	}
	if s.creating == nil {
		s.creating = make(map[InstanceID]struct{})
	}
	s.creating[reqID] = struct{}{}
	return nil
}

func (s *Switch) runInstance(reqID [24]byte, instance interface{}, allOps []*spec.Operator, initiatorPubKey *rsa.PublicKey, operationType string) ([]byte, error) {
	pub, err := spec_crypto.EncodeRSAPublicKey(initiatorPubKey)
	if err != nil {
		return nil, err
	}
	instanceID, err := utils.GetInstanceIDfromMsg(instance, reqID, pub)
	if err != nil {
		return nil, err
	}
	if err := s.validateInstances(instanceID); err != nil {
		return nil, err
	}
	resp, err := s.startInstance(instanceID, allOps, instance, initiatorPubKey)
	if err != nil {
		return nil, fmt.Errorf("%s: failed to create instance: %w", operationType, err)
	}
	return resp, nil
}
