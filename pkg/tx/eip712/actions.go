package eip712

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/celestiaorg/celestia-app/v12/pkg/appconsts"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/bech32"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	bank "github.com/cosmos/cosmos-sdk/x/bank/types"
	distribution "github.com/cosmos/cosmos-sdk/x/distribution/types"
	gov "github.com/cosmos/cosmos-sdk/x/gov/types/v1"
	staking "github.com/cosmos/cosmos-sdk/x/staking/types"
)

func tia(c sdk.Coin) (string, error) {
	if c.Denom != appconsts.BondDenom || c.Amount.IsNil() || !c.Amount.IsPositive() {
		return "", errors.New("expected a positive amount in utia")
	}
	digits := c.Amount.String()
	if len(digits) < 7 {
		digits = strings.Repeat("0", 7-len(digits)) + digits
	}
	i := len(digits) - 6
	return strings.TrimRight(strings.TrimRight(digits[:i]+"."+digits[i:], "0"), ".") + " TIA", nil
}

func address(s, prefix string) bool {
	hrp, raw, err := bech32.DecodeAndConvert(s)
	return err == nil && hrp == prefix && s == strings.ToLower(s) && (len(raw) == 20 || len(raw) == 32)
}

func describe(msg *codectypes.Any, signer string, mode signing.SignMode) (string, []field, error) {
	const validator = "celestiavaloper"
	invalid := errors.New("invalid or unsupported TIA wallet action")
	if msg == nil {
		return "", nil, invalid
	}
	// The message type chooses both the prompt and the operation being executed.
	prompt := func(label string, details ...field) []field {
		if mode == legacyMode {
			return details
		}
		return append([]field{{"action", label}}, details...)
	}
	validatorField := func(name, addr string) field {
		if mode == legacyMode {
			name = "validator"
		}
		return field{name, addr}
	}
	var action string
	var amount sdk.Coin
	var target field
	switch msg.TypeUrl {
	case changeKeyURL:
		var m authtypes.MsgChangePubKey
		if mode == legacyMode || m.Unmarshal(msg.Value) != nil || m.Address != signer || m.PubKey == nil ||
			m.PubKey.TypeUrl != lean.TypeURL || len(m.PubKeySignature) != lean.WalletSignatureSize {
			return "", nil, invalid
		}
		var key lean.PubKey
		if key.Unmarshal(m.PubKey.Value) != nil || len(key.Key) != lean.PubKeySize {
			return "", nil, invalid
		}
		return "RotateCelestiaKey", prompt("Rotate to leanSPHINCS", field{"newPublicKey", "0x" + hex.EncodeToString(key.Key)}), nil
	case "/cosmos.bank.v1beta1.MsgSend":
		var m bank.MsgSend
		if m.Unmarshal(msg.Value) != nil || m.FromAddress != signer || len(m.Amount) != 1 || !address(m.ToAddress, "celestia") {
			return "", nil, invalid
		}
		action, amount, target = "SendTIA", m.Amount[0], field{"recipient", m.ToAddress}
	case "/cosmos.staking.v1beta1.MsgDelegate":
		var m staking.MsgDelegate
		if m.Unmarshal(msg.Value) != nil || m.DelegatorAddress != signer || !address(m.ValidatorAddress, validator) {
			return "", nil, invalid
		}
		action, amount, target = "StakeTIA", m.Amount, validatorField("stakeToValidator", m.ValidatorAddress)
	case "/cosmos.staking.v1beta1.MsgUndelegate":
		var m staking.MsgUndelegate
		if m.Unmarshal(msg.Value) != nil || m.DelegatorAddress != signer || !address(m.ValidatorAddress, validator) {
			return "", nil, invalid
		}
		action, amount, target = "UnstakeTIA", m.Amount, validatorField("unstakeFromValidator", m.ValidatorAddress)
	case "/cosmos.staking.v1beta1.MsgBeginRedelegate":
		var m staking.MsgBeginRedelegate
		if m.Unmarshal(msg.Value) != nil || m.DelegatorAddress != signer || !address(m.ValidatorSrcAddress, validator) ||
			!address(m.ValidatorDstAddress, validator) || m.ValidatorSrcAddress == m.ValidatorDstAddress {
			return "", nil, invalid
		}
		value, err := tia(m.Amount)
		return "RedelegateTIA", prompt("Redelegate", field{"amount", value}, field{"fromValidator", m.ValidatorSrcAddress}, field{"toValidator", m.ValidatorDstAddress}), err
	case "/cosmos.distribution.v1beta1.MsgWithdrawDelegatorReward":
		var m distribution.MsgWithdrawDelegatorReward
		if m.Unmarshal(msg.Value) != nil || m.DelegatorAddress != signer || !address(m.ValidatorAddress, validator) {
			return "", nil, invalid
		}
		return "ClaimRewards", prompt("Claim rewards", validatorField("rewardsFromValidator", m.ValidatorAddress)), nil
	case "/cosmos.gov.v1.MsgVote":
		var m gov.MsgVote
		if m.Unmarshal(msg.Value) != nil || m.Voter != signer || m.ProposalId == 0 || m.Metadata != "" {
			return "", nil, invalid
		}
		options := [...]string{gov.OptionYes: "Yes", gov.OptionAbstain: "Abstain", gov.OptionNo: "No", gov.OptionNoWithVeto: "No with veto"}
		if m.Option <= 0 || m.Option >= gov.VoteOption(len(options)) {
			return "", nil, invalid
		}
		return "Vote", prompt("Vote", field{"proposal", strconv.FormatUint(m.ProposalId, 10)}, field{"choice", options[m.Option]}), nil
	default:
		return "", nil, invalid
	}
	value, err := tia(amount)
	return action, prompt(strings.TrimSuffix(action, "TIA"), field{"amount", value}, target), err
}
