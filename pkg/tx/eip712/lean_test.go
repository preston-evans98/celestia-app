package eip712_test

import (
	"encoding/json"
	"os"
	"testing"

	txsigning "cosmossdk.io/x/tx/signing"
	"github.com/celestiaorg/celestia-app/v12/app"
	"github.com/celestiaorg/celestia-app/v12/app/encoding"
	"github.com/celestiaorg/celestia-app/v12/pkg/tx/eip712"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	sdk "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
)

// This is the original MetaMask devnet staking response wrapped into TxRaw
// by the browser client. The SDK independently reconstructs the signed data.
func TestWalletLeanMetaMask(t *testing.T) {
	var fixture struct{ Address, Digest, ProofDigest, Raw string }
	bz, err := os.ReadFile("testdata/lean.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(bz, &fixture))
	cfg := encoding.MakeConfig(app.ModuleEncodingRegisters...)
	tx, err := cfg.TxConfig.TxDecoder()(hexutil.MustDecode(fixture.Raw))
	require.NoError(t, err)
	sigs, err := tx.(authsigning.Tx).GetSignaturesV2()
	require.NoError(t, err)
	require.Len(t, sigs, 1)
	pk := sigs[0].PubKey.(*lean.PubKey)
	addr := sdk.AccAddress(pk.Address())
	require.Equal(t, fixture.Address, addr.String())
	single := sigs[0].Data.(*signing.SingleSignatureData)
	require.Equal(t, eip712.LeanMode, single.SignMode)
	data := tx.(authsigning.V2AdaptableTx).GetSigningTxData()
	signer := txsigning.SignerData{Address: addr.String(), ChainID: "celestiadev"}
	digest, err := eip712.Digest(signer, data, pk)
	require.NoError(t, err)
	require.Equal(t, fixture.Digest, hexutil.Encode(digest))
	require.NoError(t, eip712.Verify(pk, signer, data, single.Signature))
	proof := authtypes.ChangePubKeySignBytes(signer.ChainID, 42, addr, pk)
	require.Equal(t, fixture.ProofDigest, hexutil.Encode(lean.ProofDigest(signer.ChainID, signer.Address, proof)))
	signer.AccountNumber++
	require.Error(t, eip712.Verify(pk, signer, data, single.Signature))
	signer.AccountNumber--
	signer.ChainID = "celestia"
	require.Error(t, eip712.Verify(pk, signer, data, single.Signature))
}
