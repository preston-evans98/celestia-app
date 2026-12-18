package eip712_test

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	txsigning "cosmossdk.io/x/tx/signing"
	"github.com/celestiaorg/celestia-app/v13/app"
	"github.com/celestiaorg/celestia-app/v13/app/encoding"
	"github.com/celestiaorg/celestia-app/v13/pkg/tx/eip712"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

type vector struct{ Action, Digest, Raw, WrongActionSignature string }

func vectors(t testing.TB, file string) []vector {
	t.Helper()
	bz, err := os.ReadFile("testdata/" + file)
	require.NoError(t, err)
	var vs []vector
	require.NoError(t, json.Unmarshal(bz, &vs))
	require.Len(t, vs, 6)
	return vs
}

func decode(t testing.TB, v vector) (txsigning.SignerData, txsigning.TxData, *secp256k1.PubKey, []byte) {
	t.Helper()
	raw, err := hex.DecodeString(v.Raw)
	require.NoError(t, err)
	decoded, err := encoding.MakeConfig(app.ModuleEncodingRegisters...).TxConfig.TxDecoder()(raw)
	require.NoError(t, err)
	sigs, err := decoded.(authsigning.Tx).GetSignaturesV2()
	require.NoError(t, err)
	require.Len(t, sigs, 1)
	pk := sigs[0].PubKey.(*secp256k1.PubKey)
	signer := txsigning.SignerData{
		Address: sdk.AccAddress(pk.Address()).String(),
		ChainID: "celestiadev", AccountNumber: 9007199254740993, Sequence: 3,
	}
	return signer, decoded.(authsigning.V2AdaptableTx).GetSigningTxData(), pk, sigs[0].Data.(*signing.SingleSignatureData).Signature
}

func TestWalletLegacyReplay(t *testing.T) {
	for _, v := range vectors(t, "legacy.json") {
		signer, data, pk, sig := decode(t, v)
		require.NoError(t, eip712.Verify(pk, signer, data, sig), v.Action)
	}
}

func TestWalletVectors(t *testing.T) {
	for _, v := range vectors(t, "vectors.json") {
		t.Run(v.Action, func(t *testing.T) {
			signer, data, pk, sig := decode(t, v)
			digest, err := eip712.Digest(signer, data, pk)
			require.NoError(t, err)
			require.Equal(t, v.Digest, hex.EncodeToString(digest))
			require.NoError(t, eip712.Verify(pk, signer, data, sig))
			// Same native bytes and key, signed with a misleading action.
			wrong, err := hex.DecodeString(v.WrongActionSignature)
			require.NoError(t, err)
			require.Len(t, wrong, 64)
			require.ErrorContains(t, eip712.Verify(pk, signer, data, wrong), "invalid EIP-712 signature")
			other := signer
			other.AccountNumber++
			require.Error(t, eip712.Verify(pk, other, data, sig))
			other = signer
			other.Sequence++
			require.Error(t, eip712.Verify(pk, other, data, sig))
			for _, network := range []string{"celestia", "mocha-5", "test-app"} {
				other = signer
				other.ChainID = network
				require.Error(t, eip712.Verify(pk, other, data, sig))
			}
			require.Error(t, eip712.Verify(pk, signer, data, sig[:63]))
			highS := append([]byte(nil), sig...)
			new(big.Int).Sub(gethcrypto.S256().Params().N, new(big.Int).SetBytes(sig[32:])).FillBytes(highS[32:])
			require.Error(t, eip712.Verify(pk, signer, data, highS))
		})
	}
}

func TestWalletRejectsUnsupportedShapes(t *testing.T) {
	signer, data, pk, sig := decode(t, vectors(t, "vectors.json")[0])
	for _, mutate := range []func(*tx.TxBody, *tx.AuthInfo){
		func(b *tx.TxBody, _ *tx.AuthInfo) { b.Messages = nil },
		func(b *tx.TxBody, _ *tx.AuthInfo) { b.Messages = append(b.Messages, b.Messages[0]) },
		func(b *tx.TxBody, _ *tx.AuthInfo) { b.Messages[0].TypeUrl = "/cosmos.authz.v1beta1.MsgExec" },
		func(b *tx.TxBody, _ *tx.AuthInfo) { b.Memo = "123\u202e45" },
		func(b *tx.TxBody, _ *tx.AuthInfo) { b.NonCriticalExtensionOptions = b.Messages },
		func(b *tx.TxBody, _ *tx.AuthInfo) { b.ExtensionOptions = b.Messages },
		func(_ *tx.TxBody, a *tx.AuthInfo) { a.Fee.Granter = signer.Address },
		func(_ *tx.TxBody, a *tx.AuthInfo) { a.Fee.Amount[0].Denom = "uatom" },
		func(_ *tx.TxBody, a *tx.AuthInfo) { a.SignerInfos[0].PublicKey = nil },
		func(_ *tx.TxBody, a *tx.AuthInfo) {
			a.SignerInfos[0].ModeInfo.GetSingle().Mode = signing.SignMode_SIGN_MODE_DIRECT
		},
		func(_ *tx.TxBody, a *tx.AuthInfo) { a.SignerInfos = append(a.SignerInfos, a.SignerInfos[0]) },
	} {
		var b tx.TxBody
		var a tx.AuthInfo
		require.NoError(t, b.Unmarshal(data.BodyBytes))
		require.NoError(t, a.Unmarshal(data.AuthInfoBytes))
		mutate(&b, &a)
		modified := data
		var err error
		modified.BodyBytes, err = b.Marshal()
		require.NoError(t, err)
		modified.AuthInfoBytes, err = a.Marshal()
		require.NoError(t, err)
		_, err = eip712.Digest(signer, modified, pk)
		require.Error(t, err)
	}
	var b tx.TxBody
	require.NoError(t, b.Unmarshal(data.BodyBytes))
	b.Memo = "Deposit 456"
	changed, err := b.Marshal()
	require.NoError(t, err)
	data.BodyBytes = changed
	_, err = eip712.Digest(signer, data, pk)
	require.NoError(t, err)
	require.Error(t, eip712.Verify(pk, signer, data, sig))
}
