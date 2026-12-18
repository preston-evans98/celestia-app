// This tool checks the MetaMask proof of concept's signature, offline.
// It is not an Ethereum account-policy validator or a Cosmos ante handler.
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cosmos/btcutil/bech32"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

const (
	testAccount  = "0x1111111111111111111111111111111111111111"
	discovery    = "DiscoverCelestiaAccount"
	keyOffset    = 1 + common.AddressLength + common.HashLength
	proofOffset  = keyOffset + pq.PublicKeySize
	envelopeSize = proofOffset + pq.SignatureSize
)

var verifier = common.HexToAddress("0x67c3c9Cd3BcEBE23660B1cff2899E2b4557b6D87")

type request struct {
	Account   string             `json:"account"`
	ChainID   string             `json:"chainId"`
	Data      apitypes.TypedData `json:"typedData"`
	Signature string             `json:"signature"`
}

type result struct {
	Valid     bool   `json:"valid"`
	PublicKey string `json:"publicKey"`
	Address   string `json:"address"`
	Digest    string `json:"digest"`
}

func address(key []byte) (string, error) {
	sum := sha256.Sum256(key)
	return bech32.EncodeFromBase256("celestia", sum[:20])
}

// Restrict both signing and verification to the demo's flat, bounded schemas.
// Never pass arbitrary nested type definitions to a recursive encoder.
var actions = map[string]string{
	"StakeTIA": "amount stakeToValidator", "UnstakeTIA": "amount unstakeFromValidator",
	"RedelegateTIA": "amount fromValidator toValidator", "SendTIA": "amount recipient",
	"Vote": "proposal choice", "ClaimRewards": "rewardsFromValidator",
}

func (r request) digest() (common.Hash, error) {
	td := r.Data
	invalid := errors.New("unexpected TIA demo message or wallet context")
	if !common.IsHexAddress(r.Account) || len(r.Account) != 42 || !strings.HasPrefix(r.Account, "0x") ||
		(r.ChainID != "0x539" && r.ChainID != "0x2a0f1895") ||
		td.Domain != (apitypes.TypedDataDomain{Name: "Celestia", Version: "1"}) ||
		len(td.Types) != 2 || td.Message["network"] != "celestiadev" {
		return common.Hash{}, invalid
	}
	fields := []apitypes.Type{{Name: "purpose", Type: "string"}, {Name: "account", Type: "address"}, {Name: "network", Type: "string"}}
	if td.PrimaryType == discovery {
		if td.Message["account"] != r.Account || td.Message["purpose"] != "Derive my Celestia address" {
			return common.Hash{}, invalid
		}
	} else {
		detail, ok := actions[td.PrimaryType]
		if !ok {
			return common.Hash{}, invalid
		}
		fields = nil
		for _, name := range strings.Fields("network action " + detail + " fee from") {
			fields = append(fields, apitypes.Type{Name: name, Type: "string"})
		}
		fields = append(fields, apitypes.Type{Name: "transactionHash", Type: "bytes32"})
	}
	if !slices.Equal(td.Types["EIP712Domain"], []apitypes.Type{{Name: "name", Type: "string"}, {Name: "version", Type: "string"}}) ||
		!slices.Equal(td.Types[td.PrimaryType], fields) || len(td.Message) != len(fields) {
		return common.Hash{}, invalid
	}
	for _, field := range fields {
		s, ok := td.Message[field.Name].(string)
		if !ok || len(s) == 0 || len(s) > 256 {
			return common.Hash{}, invalid
		}
	}
	inner, _, err := apitypes.TypedDataAndHash(td)
	if err != nil {
		return common.Hash{}, fmt.Errorf("typed data: %w", err)
	}
	chain, err := hexutil.DecodeUint64(r.ChainID)
	if err != nil {
		return common.Hash{}, err
	}
	outer := apitypes.TypedData{
		Types: apitypes.Types{
			"EIP712Domain":   {{Name: "name", Type: "string"}, {Name: "version", Type: "string"}, {Name: "chainId", Type: "uint256"}, {Name: "verifyingContract", Type: "address"}},
			"AccountMessage": {{Name: "hash", Type: "bytes32"}},
		},
		PrimaryType: "AccountMessage",
		Domain:      apitypes.TypedDataDomain{Name: "LeanAccount", Version: "1", ChainId: math.NewHexOrDecimal256(int64(chain)), VerifyingContract: r.Account},
		Message:     apitypes.TypedDataMessage{"hash": hexutil.Encode(inner)},
	}
	h, _, err := apitypes.TypedDataAndHash(outer)
	return common.BytesToHash(h), err
}

// MetaMask signs a 32-byte digest right-padded to the devnet-0 profile width.
func padded(h common.Hash) []byte {
	var msg [pq.MessageSize]byte
	copy(msg[:], h[:])
	return msg[:]
}

func verify(r request) (result, error) {
	if len(r.Signature) != 2+2*envelopeSize {
		return result{}, errors.New("wrong PQ envelope length")
	}
	b, err := hexutil.Decode(r.Signature)
	if err != nil || b[0] != 1 || !bytes.Equal(b[1:21], verifier[:]) {
		return result{}, errors.New("invalid PQ envelope or verifier")
	}
	key := b[keyOffset:proofOffset]
	if !bytes.Equal(b[21:keyOffset], crypto.Keccak256(key)) {
		return result{}, errors.New("public key commitment mismatch")
	}
	addr, err := address(key)
	if err != nil {
		return result{}, err
	}
	if r.Data.PrimaryType != discovery && r.Data.Message["from"] != addr {
		return result{}, errors.New("credential does not match sender")
	}
	h, err := r.digest()
	if err != nil {
		return result{}, err
	}
	if !pq.Verify(key, padded(h), b[proofOffset:]) {
		return result{}, errors.New("invalid leanSPHINCS signature")
	}
	return result{true, hexutil.Encode(key), addr, h.Hex()}, nil
}
