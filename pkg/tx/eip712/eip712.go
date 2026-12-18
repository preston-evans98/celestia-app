// Package eip712 verifies wallet signatures over native Celestia transactions.
// Adapted from Damian Nolan's signing prototype (8aa8e5a93). The existing
// SDK verifier hook supplies the authorized account key.
package eip712

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"

	txsigning "cosmossdk.io/x/tx/signing"
	"github.com/celestiaorg/celestia-app/v12/pkg/appconsts"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	"github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Mode is a prototype-only protobuf enum value. Do not register it with
// the general SDK handler map, including its nested multisignature path.
const Mode signing.SignMode = 713

// LeanMode signs the same prompts with the devnet LeanAccount wrapper.
const (
	LeanMode     signing.SignMode = 714
	changeKeyURL                  = "/cosmos.auth.v1beta1.MsgChangePubKey"
)

// The original devnet signed the action only through the primary type.
// Retain its exact schema for replay, without trying a second signature.
const legacyMode signing.SignMode = 712

func IsMode(mode signing.SignMode) bool {
	return mode == Mode || mode == legacyMode || mode == LeanMode
}

// Enabled limits this experiment to new local v13 chains and the test harness.
func Enabled(chainID string) bool {
	return appconsts.Version == 13 && (chainID == "celestiadev" || chainID == "test-app")
}

// Verify receives the authorized key and account address from the SDK.
// After rotation this key can derive a different address. Digest binds the
// sender to the actual account and AuthInfo to its current credential.
func Verify(key cryptotypes.PubKey, signer txsigning.SignerData, data txsigning.TxData, signature []byte) error {
	digest, err := Digest(signer, data, key)
	if err != nil {
		return err
	}
	switch pk := key.(type) {
	case *lean.PubKey:
		if !pk.VerifyWallet(digest, signature) {
			return errors.New("invalid leanSPHINCS wallet signature")
		}
	case *secp256k1.PubKey:
		if len(signature) != 64 || !gethcrypto.VerifySignature(pk.Key, digest, signature) {
			return errors.New("invalid EIP-712 signature")
		}
	default:
		return errors.New("unsupported wallet public key")
	}
	return nil
}

func matchesKey(info *tx.SignerInfo, key cryptotypes.PubKey, mode signing.SignMode) bool {
	if info == nil || info.PublicKey == nil {
		return false
	}
	var pub []byte
	var err error
	switch pk := key.(type) {
	case *lean.PubKey:
		if mode != LeanMode || info.PublicKey.TypeUrl != lean.TypeURL || len(pk.GetKey()) != lean.PubKeySize {
			return false
		}
		pub, err = pk.Marshal()
	case *secp256k1.PubKey:
		if pk == nil || len(pk.Key) != secp256k1.PubKeySize || (mode != Mode && mode != legacyMode) || info.PublicKey.TypeUrl != "/cosmos.crypto.secp256k1.PubKey" {
			return false
		}
		pub, err = pk.Marshal()
	default:
		return false
	}
	return err == nil && bytes.Equal(info.PublicKey.Value, pub)
}

// Digest reconstructs the wallet prompt from the same bytes that the cache
// keys and the strict SDK decoder executes. The SDK adapter omits some fields
// (including tips), so do not use its converted AuthInfo for validation.
func Digest(signer txsigning.SignerData, data txsigning.TxData, key cryptotypes.PubKey) ([]byte, error) {
	if !Enabled(signer.ChainID) || !address(signer.Address, "celestia") {
		return nil, errors.New("unsupported EIP-712 chain or signer")
	}
	// Bound the extra decoding work independently of the global tx size cap.
	// Only a key change carries an additional fixed-size proof.
	const actionLimit = 2048
	if len(data.BodyBytes) > actionLimit+lean.WalletSignatureSize || len(data.AuthInfoBytes) > 512 {
		return nil, errors.New("oversized wallet transaction")
	}
	var body tx.TxBody
	var auth tx.AuthInfo
	if body.Unmarshal(data.BodyBytes) != nil || len(body.Messages) != 1 || body.Messages[0] == nil ||
		(len(data.BodyBytes) > actionLimit && body.Messages[0].TypeUrl != changeKeyURL) ||
		len(body.ExtensionOptions) != 0 || len(body.NonCriticalExtensionOptions) != 0 {
		return nil, errors.New("expected one wallet action without extensions")
	}
	if auth.Unmarshal(data.AuthInfoBytes) != nil || len(auth.SignerInfos) != 1 || auth.Tip != nil ||
		auth.Fee == nil || auth.Fee.Payer != "" || auth.Fee.Granter != "" || len(auth.Fee.Amount) != 1 {
		return nil, errors.New("expected one signer paying its own TIA fee")
	}
	info := auth.SignerInfos[0]
	mode := info.GetModeInfo().GetSingle().GetMode()
	if !matchesKey(info, key, mode) || info.Sequence != signer.Sequence {
		return nil, errors.New("unexpected wallet signer info")
	}
	primaryType, fields, err := describe(body.Messages[0], signer.Address, mode)
	if err != nil {
		return nil, err
	}
	fee, err := tia(auth.Fee.Amount[0])
	if err != nil {
		return nil, err
	}
	if mode != legacyMode {
		fields = append([]field{{"network", signer.ChainID}}, fields...)
		fields = append(fields, field{"fee", fee})
	}
	if body.Memo != "" {
		// Prevent invisible characters or bidi overrides in exchange memos.
		if len(body.Memo) > 256 || strings.IndexFunc(body.Memo, func(r rune) bool { return r < 32 || r > 126 }) >= 0 {
			return nil, errors.New("expected a printable ASCII memo of at most 256 bytes")
		}
		fields = append(fields, field{"memo", body.Memo})
	}
	if mode == legacyMode {
		fields = append(fields, field{"fee", fee}, field{"from", signer.Address}, field{"network", signer.ChainID})
	} else {
		fields = append(fields, field{"from", signer.Address})
	}
	if body.TimeoutHeight != 0 {
		fields = append(fields, field{"expiresAtHeight", strconv.FormatUint(body.TimeoutHeight, 10)})
	}

	// Commit to every byte, including gas, sequence and account number,
	// without cluttering the wallet prompt with low-level protobuf fields.
	doc := tx.SignDoc{BodyBytes: data.BodyBytes, AuthInfoBytes: data.AuthInfoBytes, ChainId: signer.ChainID, AccountNumber: signer.AccountNumber}
	bz, err := doc.Marshal()
	if err != nil {
		return nil, err
	}
	return digest(primaryType, fields, sha256.Sum256(bz)), nil
}

type field struct{ name, value string }

func hash(s string) []byte { return gethcrypto.Keccak256([]byte(s)) }

// The Celestia network is signed explicitly. No Ethereum network switch or
// numeric chain ID is required. EIP-712 encodes dynamic string values as hashes.
var domain = gethcrypto.Keccak256(hash("EIP712Domain(string name,string version)"), hash("Celestia"), hash("1"))

func digest(action string, fields []field, commitment [32]byte) []byte {
	var schema strings.Builder
	schema.WriteString(action + "(")
	words := make([][]byte, len(fields)+2)
	for i, f := range fields {
		schema.WriteString("string " + f.name + ",")
		words[i+1] = hash(f.value)
	}
	schema.WriteString("bytes32 transactionHash)")
	words[0] = hash(schema.String())
	words[len(words)-1] = commitment[:]
	return gethcrypto.Keccak256([]byte{0x19, 0x01}, domain, gethcrypto.Keccak256(words...))
}
