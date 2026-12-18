// Package eip712 verifies wallet signatures over native Celestia transactions.
// Adapted from Damian Nolan's signing prototype (8aa8e5a93). The existing
// secp256k1 public key and SDK verifier hook replace public key recovery.
package eip712

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"

	txsigning "cosmossdk.io/x/tx/signing"
	"github.com/celestiaorg/celestia-app/v12/pkg/appconsts"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	"github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Mode is a prototype-only protobuf enum value. Do not register it with
// the general SDK handler map, including its nested multisignature path.
const Mode signing.SignMode = 713

// The original devnet signed the action only through the primary type.
// Retain its exact schema for replay, without trying a second signature.
const legacyMode signing.SignMode = 712

func IsMode(mode signing.SignMode) bool {
	return mode == Mode || mode == legacyMode
}

// Enabled limits this experiment to new local v13 chains and the test harness.
func Enabled(chainID string) bool {
	return appconsts.Version == 13 && (chainID == "celestiadev" || chainID == "test-app")
}

// Verify checks a low-S R || S signature. The client removes the recovery byte.
// The SDK verifier hook supplies the account address and its authorized key
// from state. After ADR-034 rotation that key derives a different address.
// Digest binds the message sender to the account and AuthInfo to this key.
// As for direct signing, the ante chain already meters one secp256k1 check.
func Verify(key cryptotypes.PubKey, signer txsigning.SignerData, data txsigning.TxData, signature []byte) error {
	pk, ok := key.(*secp256k1.PubKey)
	if !ok || pk == nil || len(pk.Key) != secp256k1.PubKeySize || len(signature) != 64 {
		return errors.New("expected a secp256k1 key and 64-byte signature")
	}
	digest, err := Digest(signer, data, pk)
	if err != nil {
		return err
	}
	if !gethcrypto.VerifySignature(pk.Key, digest, signature) {
		return errors.New("invalid EIP-712 signature")
	}
	return nil
}

// Digest reconstructs the wallet prompt from the same bytes that the cache
// keys and the strict SDK decoder executes. The SDK adapter omits some fields
// (including tips), so do not use its converted AuthInfo for validation.
func Digest(signer txsigning.SignerData, data txsigning.TxData, pk *secp256k1.PubKey) ([]byte, error) {
	if !Enabled(signer.ChainID) || pk == nil || len(pk.Key) != secp256k1.PubKeySize ||
		!address(signer.Address, "celestia") {
		return nil, errors.New("unsupported EIP-712 chain or signer")
	}
	// Bound the extra decoding work independently of the global tx size cap.
	if len(data.BodyBytes) > 2048 || len(data.AuthInfoBytes) > 512 {
		return nil, errors.New("oversized wallet transaction")
	}
	var body tx.TxBody
	var auth tx.AuthInfo
	if body.Unmarshal(data.BodyBytes) != nil || len(body.Messages) != 1 ||
		len(body.ExtensionOptions) != 0 || len(body.NonCriticalExtensionOptions) != 0 {
		return nil, errors.New("expected one wallet action without extensions")
	}
	if auth.Unmarshal(data.AuthInfoBytes) != nil || len(auth.SignerInfos) != 1 || auth.Tip != nil ||
		auth.Fee == nil || auth.Fee.Payer != "" || auth.Fee.Granter != "" || len(auth.Fee.Amount) != 1 {
		return nil, errors.New("expected one signer paying its own TIA fee")
	}
	info := auth.SignerInfos[0]
	mode := info.GetModeInfo().GetSingle().GetMode()
	pub, err := pk.Marshal()
	if err != nil || !IsMode(mode) || info.Sequence != signer.Sequence ||
		info.PublicKey == nil || info.PublicKey.TypeUrl != "/cosmos.crypto.secp256k1.PubKey" || !bytes.Equal(info.PublicKey.Value, pub) {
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
	if mode == Mode {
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
