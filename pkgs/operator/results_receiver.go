package operator

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/common"

	spec "github.com/ssvlabs/dkg-spec"
	"github.com/ssvlabs/ssv-dkg/pkgs/crypto"
	"github.com/ssvlabs/ssv-dkg/pkgs/utils"
	"github.com/ssvlabs/ssv-dkg/pkgs/validator"
	"github.com/ssvlabs/ssv-dkg/pkgs/wire"
)

// ceremonyContext is what an instance knows about its ceremony from the authenticated request that
// created it, and this operator's own result once the ceremony produced it. A /results message for
// the instance is checked against it, never against the fields of the file it carries.
type ceremonyContext struct {
	reqID                 [24]byte
	operatorID            uint64
	network               crypto.Network
	owner                 [20]byte
	nonce                 uint64
	operators             []*spec.Operator // the committee that holds the output
	withdrawalCredentials []byte
	fork                  [4]byte
	amount                uint64
	validatorPK           []byte // resign and reshare: the validator the request names

	mu  sync.Mutex
	own *spec.Result // this operator's result of the ceremony
}

func newCeremonyContext(reqID [24]byte, operatorID uint64, network crypto.Network, message interface{}) (*ceremonyContext, error) {
	c := &ceremonyContext{reqID: reqID, operatorID: operatorID, network: network}
	switch msg := message.(type) {
	case *spec.Init:
		c.owner, c.nonce, c.operators = msg.Owner, msg.Nonce, msg.Operators
		c.withdrawalCredentials, c.fork, c.amount = msg.WithdrawalCredentials, msg.Fork, msg.Amount
	case *wire.ResignMessage:
		if msg.Resign == nil {
			return nil, errors.New("resign message is empty")
		}
		r := msg.Resign
		c.owner, c.nonce, c.operators = r.Owner, r.Nonce, msg.Operators
		c.withdrawalCredentials, c.fork, c.amount = r.WithdrawalCredentials, r.Fork, r.Amount
		c.validatorPK = r.ValidatorPubKey
	case *wire.ReshareMessage:
		if msg.Reshare == nil {
			return nil, errors.New("reshare message is empty")
		}
		r := msg.Reshare
		c.owner, c.nonce, c.operators = r.Owner, r.Nonce, r.NewOperators
		c.withdrawalCredentials, c.fork, c.amount = r.WithdrawalCredentials, r.Fork, r.Amount
		c.validatorPK = r.ValidatorPubKey
	default:
		return nil, fmt.Errorf("cant determine the ceremony message type")
	}
	return c, nil
}

// recordResponse keeps this operator's own result when resp, a response the instance sends to the
// initiator, carries it.
func (c *ceremonyContext) recordResponse(resp []byte) {
	st := &wire.SignedTransport{}
	if err := st.UnmarshalSSZ(resp); err != nil || st.Message == nil || st.Message.Type != wire.OutputMessageType {
		return
	}
	res := &spec.Result{}
	if err := res.UnmarshalSSZ(st.Message.Data); err != nil {
		return
	}
	if res.OperatorID != c.operatorID || res.RequestID != c.reqID {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.own = res
}

func (c *ceremonyContext) ownResult() (*spec.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.own == nil {
		return nil, errors.New("the ceremony has not produced this operator's result")
	}
	return c.own, nil
}

// boundCeremony is the ceremony context of one instance.
type boundCeremony struct {
	inst Instance
	ctx  *ceremonyContext
}

// ceremonyOf returns the ceremony context of inst, the instance stored under id.
func (s *Switch) ceremonyOf(id InstanceID, inst Instance) (*ceremonyContext, error) {
	s.Mtx.RLock()
	defer s.Mtx.RUnlock()
	b, ok := s.ceremonies[id]
	if !ok || b.inst != inst {
		return nil, errors.New("the instance holds no ceremony context")
	}
	return b.ctx, nil
}

// recordCeremonyResponse keeps this operator's own result when a response of inst carries it.
func (s *Switch) recordCeremonyResponse(id InstanceID, inst Instance, resp []byte) {
	if ctx, err := s.ceremonyOf(id, inst); err == nil {
		ctx.recordResponse(resp)
	}
}

// heldCeremony returns, from one critical section, the instance held under id and the ceremony
// context bound to it.
func (s *Switch) heldCeremony(id InstanceID) (Instance, *ceremonyContext, error) {
	s.Mtx.RLock()
	defer s.Mtx.RUnlock()
	inst, ok := s.Instances[id]
	if !ok {
		return nil, nil, utils.ErrMissingInstance
	}
	b, ok := s.ceremonies[id]
	if !ok || b.inst != inst {
		return nil, nil, errors.New("the instance holds no ceremony context")
	}
	return inst, b.ctx, nil
}

// authenticateResult checks that a result message is signed by the initiator that started inst
// and names this operator, and returns this operator's ID.
func (s *Switch) authenticateResult(inst Instance, incMsg *wire.SignedTransport, resData *wire.ResultData) (uint64, error) {
	if incMsg.Message.Type != wire.ResultMessageType {
		return 0, fmt.Errorf("wrong message type %s expected %s", incMsg.Message.Type, wire.ResultMessageType)
	}
	msgBytes, err := incMsg.Message.MarshalSSZ()
	if err != nil {
		return 0, err
	}
	// Check that incoming message signature is valid
	if err := inst.VerifyInitiatorMessage(msgBytes, incMsg.Signature); err != nil {
		return 0, err
	}
	return spec.OperatorIDByPubKey(resData.Operators, s.PubKeyBytes)
}

// verifyResult checks a result message against the ceremony of the instance it names and returns
// the files to store, decoded from the exact bytes received. The file must be the v2.0.0 output of
// that ceremony: its deployment, owner, nonce, validator key and operators, passing the complete
// shares data check, and carrying this operator's own share key, encrypted share and share proof.
func (c *ceremonyContext) verifyResult(resData *wire.ResultData, operatorID uint64) (*wire.DepositDataCLI, *wire.KeySharesCLI, []*wire.SignedProof, error) {
	own, err := c.ownResult()
	if err != nil {
		return nil, nil, nil, err
	}
	if operatorID != c.operatorID {
		return nil, nil, nil, fmt.Errorf("result names operator %d, this operator is %d", operatorID, c.operatorID)
	}
	if !spec.EqualOperators(resData.Operators, c.operators) {
		return nil, nil, nil, errors.New("result operators are not the operators of the ceremony")
	}
	validatorPK := c.validatorPK
	if validatorPK == nil {
		validatorPK = own.SignedProof.Proof.ValidatorPubKey
	}
	if !bytes.Equal(own.SignedProof.Proof.ValidatorPubKey, validatorPK) {
		return nil, nil, nil, errors.New("this operator's result is for another validator")
	}
	valPub := hex.EncodeToString(validatorPK)

	// The files, decoded from the bytes received; each must be the encoding of what it decodes to,
	// so that what is stored is exactly what was received.
	if len(resData.DepositData) == 0 {
		return nil, nil, nil, errors.New("result carries no deposit data")
	}
	var dep *wire.DepositDataCLI
	if err := decodeCanonicalJSON(resData.DepositData, &dep); err != nil {
		return nil, nil, nil, fmt.Errorf("deposit data: %w", err)
	} else if dep == nil {
		return nil, nil, nil, errors.New("deposit data: <nil>")
	}
	var ks *wire.KeySharesCLI
	if err := decodeCanonicalJSON(resData.KeysharesData, &ks); err != nil {
		return nil, nil, nil, fmt.Errorf("keyshares: %w", err)
	} else if ks == nil {
		return nil, nil, nil, errors.New("keyshares: <nil>")
	}
	var proofs []*wire.SignedProof
	if err := decodeCanonicalJSON(resData.Proofs, &proofs); err != nil {
		return nil, nil, nil, fmt.Errorf("proofs: %w", err)
	}
	// A null item or proof decodes to nil; refuse it before any check reads it.
	for i, item := range ks.Shares {
		if item == nil {
			return nil, nil, nil, fmt.Errorf("keyshares: item %d is null", i)
		}
	}
	for i, p := range proofs {
		if p == nil || p.Proof == nil {
			return nil, nil, nil, fmt.Errorf("proofs: proof %d is null", i)
		}
	}
	if ks.Version != wire.KeysharesVersionV200 {
		return nil, nil, nil, fmt.Errorf("keyshares file version %q; this operator stores only %q", ks.Version, wire.KeysharesVersionV200)
	}

	// The complete check, on the ceremony's expectations.
	if err := crypto.ValidateSharePoPKeysharesCLI(ks, c.operators, c.owner, c.nonce, valPub, c.network); err != nil {
		return nil, nil, nil, err
	}
	if dep.PubKey != valPub {
		return nil, nil, nil, errors.New("deposit data is for another validator")
	}
	if dep.WithdrawalCredentials != hex.EncodeToString(c.withdrawalCredentials) {
		return nil, nil, nil, errors.New("deposit data withdrawal credentials are not the ceremony's")
	}
	if dep.Amount != c.amount {
		return nil, nil, nil, errors.New("deposit data amount is not the ceremony's")
	}
	if dep.ForkVersion != hex.EncodeToString(c.fork[:]) {
		return nil, nil, nil, errors.New("deposit data fork version is not the ceremony's")
	}
	_, withdrawAddress := crypto.ParseWithdrawalCredentials(c.withdrawalCredentials)
	if err := validator.ValidateSharePoPResults([]*wire.DepositDataCLI{dep}, ks, [][]*wire.SignedProof{proofs}, 1, common.Address(c.owner), c.nonce,
		common.BytesToAddress(withdrawAddress), c.network); err != nil {
		return nil, nil, nil, err
	}

	// This operator's own share, at its position.
	pos := -1
	for i, op := range c.operators {
		if op.ID == c.operatorID {
			pos = i
		}
	}
	if pos < 0 || pos >= len(proofs) || proofs[pos] == nil {
		return nil, nil, nil, errors.New("this operator is not in the ceremony's committee")
	}
	sharesData, err := hex.DecodeString(strings.TrimPrefix(ks.Shares[0].Payload.SharesData, "0x"))
	if err != nil {
		return nil, nil, nil, err
	}
	n := len(c.operators)
	pk := sharesData[96+48*pos : 96+48*(pos+1)]
	enc := sharesData[96+48*n+crypto.EncryptedKeyLength*pos : 96+48*n+crypto.EncryptedKeyLength*(pos+1)]
	pop := sharesData[96+304*n+96*pos : 96+304*n+96*(pos+1)]
	if !bytes.Equal(pk, own.SignedProof.Proof.SharePubKey) || !bytes.Equal(enc, own.SignedProof.Proof.EncryptedShare) ||
		!bytes.Equal(pop, own.SharePoP[:]) {
		return nil, nil, nil, errors.New("the shares data does not carry this operator's share")
	}
	ownProof, err := own.SignedProof.MarshalSSZ()
	if err != nil {
		return nil, nil, nil, err
	}
	gotProof, err := proofs[pos].MarshalSSZ()
	if err != nil || !bytes.Equal(ownProof, gotProof) {
		return nil, nil, nil, errors.New("the proofs do not carry this operator's proof")
	}
	return dep, ks, proofs, nil
}

// decodeCanonicalJSON decodes b into v and requires that encoding v gives b back.
func decodeCanonicalJSON(b []byte, v any) error {
	if err := json.Unmarshal(b, v); err != nil {
		return err
	}
	again, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if !bytes.Equal(again, b) {
		return errors.New("not in the encoding the initiator writes")
	}
	return nil
}
