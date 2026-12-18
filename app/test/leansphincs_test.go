package app_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	txsigning "cosmossdk.io/x/tx/signing"
	"github.com/celestiaorg/celestia-app/v12/app"
	"github.com/celestiaorg/celestia-app/v12/pkg/appconsts"
	"github.com/celestiaorg/celestia-app/v12/pkg/tx/eip712"
	testutil "github.com/celestiaorg/celestia-app/v12/test/util"
	abci "github.com/cometbft/cometbft/abci/types"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	authtypes "github.com/cosmos/cosmos-sdk/x/auth/types"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	"github.com/cosmos/gogoproto/proto"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	pq "github.com/ethereum/go-ethereum/crypto/leansphincs"
	"github.com/stretchr/testify/require"
)

type walletKey struct {
	pub  cryptotypes.PubKey
	mode signing.SignMode
	sign func([]byte) []byte
}

func newLeanWallet(t *testing.T, seed byte) walletKey {
	t.Helper()
	priv, err := pq.GenerateKey(bytes.Repeat([]byte{seed}, pq.SeedSize), pq.Standard)
	require.NoError(t, err)
	pk := &lean.PubKey{Key: priv.PublicKey()}
	return walletKey{pub: pk, mode: eip712.LeanMode, sign: func(digest []byte) []byte {
		eth := bytes.Repeat([]byte{seed}, 20)
		sig, err := priv.Sign(lean.WalletMessage(digest, 1337, eth))
		require.NoError(t, err)
		env := binary.BigEndian.AppendUint32(nil, 1337)
		env = append(env, eth...)
		env = append(env, 1)
		env = append(env, common.FromHex("0x67c3c9cd3bcebe23660b1cff2899e2b4557b6d87")...)
		env = append(env, crypto.Keccak256(pk.Key)...)
		env = append(env, pk.Key...)
		return append(env, sig...)
	}}
}

func (key walletKey) tx(t *testing.T, a *app.App, addr sdk.AccAddress, msg sdk.Msg) []byte {
	t.Helper()
	acc := committedAccount(a, addr)
	builder := a.GetTxConfig().NewTxBuilder()
	require.NoError(t, builder.SetMsgs(msg))
	builder.SetGasLimit(500000)
	builder.SetFeeAmount(sdk.NewCoins(sdk.NewInt64Coin("utia", 10000)))
	single := &signing.SingleSignatureData{SignMode: key.mode}
	sig := signing.SignatureV2{PubKey: key.pub, Data: single, Sequence: acc.GetSequence()}
	require.NoError(t, builder.SetSignatures(sig))
	data := builder.GetTx().(authsigning.V2AdaptableTx).GetSigningTxData()
	signer := txsigning.SignerData{ChainID: testutil.ChainID, Address: addr.String(), AccountNumber: acc.GetAccountNumber(), Sequence: acc.GetSequence()}
	digest, err := eip712.Digest(signer, data, key.pub)
	require.NoError(t, err)
	single.Signature = key.sign(digest)
	require.NoError(t, builder.SetSignatures(sig))
	raw, err := a.GetTxConfig().TxEncoder()(builder.GetTx())
	require.NoError(t, err)
	return raw
}

func (key walletKey) rotation(t *testing.T, a *app.App, addr sdk.AccAddress) *authtypes.MsgChangePubKey {
	t.Helper()
	proof := authtypes.ChangePubKeySignBytes(testutil.ChainID, committedAccount(a, addr).GetAccountNumber(), addr, key.pub)
	digest := lean.ProofDigest(testutil.ChainID, addr.String(), proof)
	msg, err := authtypes.NewMsgChangePubKey(addr.String(), key.pub, key.sign(digest))
	require.NoError(t, err)
	return msg
}

func acceptWalletTx(t *testing.T, a *app.App, addr sdk.AccAddress, raw []byte) {
	t.Helper()
	check, err := a.CheckTx(&abci.RequestCheckTx{Tx: raw})
	require.NoError(t, err)
	require.Equal(t, abci.CodeTypeOK, check.Code, check.Log)
	require.Equal(t, addr.Bytes(), check.Address)
	require.Equal(t, abci.ResponseProcessProposal_ACCEPT, preverifyProposalStatus(t, a, [][]byte{raw}))
	result := commitBlock(t, a, raw).TxResults[0]
	require.Equal(t, abci.CodeTypeOK, result.Code, result.Log)
	require.GreaterOrEqual(t, result.GasUsed, int64(lean.VerifyGas))
}

func TestLeanSPHINCSRotation(t *testing.T) {
	a := setupKeyRotationApp(t, 13)
	old := genesisSenderKey()
	addr := sdk.AccAddress(old.PubKey().Address())
	priv, err := crypto.ToECDSA(old.Bytes())
	require.NoError(t, err)
	current := walletKey{pub: old.PubKey(), mode: eip712.Mode, sign: func(digest []byte) []byte {
		sig, err := crypto.Sign(digest, priv)
		require.NoError(t, err)
		return sig[:64]
	}}
	next := newLeanWallet(t, 1)
	bad := next.rotation(t, a, addr)
	bad.PubKeySignature[4] ^= 1
	// An authorized change with an invalid possession proof must not update the key.
	result := commitBlock(t, a, current.tx(t, a, addr, bad)).TxResults[0]
	require.Equal(t, sdkerrors.ErrUnauthorized.ABCICode(), result.Code, result.Log)
	require.True(t, old.PubKey().Equals(committedAccount(a, addr).GetPubKey()))

	for _, target := range []walletKey{next, newLeanWallet(t, 2)} {
		acceptWalletTx(t, a, addr, current.tx(t, a, addr, target.rotation(t, a, addr)))
		account := committedAccount(a, addr)
		require.Equal(t, addr, account.GetAddress())
		require.True(t, target.pub.Equals(account.GetPubKey()))
		require.NotEqual(t, addr.Bytes(), target.pub.Address().Bytes())
		stale := current.tx(t, a, addr, sendMsg(addr))
		check, err := a.CheckTx(&abci.RequestCheckTx{Tx: stale})
		require.NoError(t, err)
		require.Equal(t, sdkerrors.ErrInvalidPubKey.ABCICode(), check.Code, check.Log)
		require.Equal(t, abci.ResponseProcessProposal_REJECT, preverifyProposalStatus(t, a, [][]byte{stale}))
		raw := target.tx(t, a, addr, sendMsg(addr))
		acceptWalletTx(t, a, addr, raw)
		check, err = a.CheckTx(&abci.RequestCheckTx{Tx: raw})
		require.NoError(t, err)
		require.NotEqual(t, abci.CodeTypeOK, check.Code)
		current = target
	}
}

func TestLeanSPHINCSNativeAccount(t *testing.T) {
	a := setupKeyRotationApp(t, 13)
	key := newLeanWallet(t, 3)
	addr := sdk.AccAddress(key.pub.Address())
	require.Len(t, addr, 20)
	funder := genesisSenderKey()
	from := sdk.AccAddress(funder.PubKey().Address())
	fund := banktypes.NewMsgSend(from, addr, sdk.NewCoins(sdk.NewInt64Coin("utia", 1000000)))
	result := commitBlock(t, a, signedTxWithKey(t, a, funder, from, fund)).TxResults[0]
	require.Equal(t, abci.CodeTypeOK, result.Code, result.Log)
	require.Nil(t, committedAccount(a, addr).GetPubKey())
	raw := key.tx(t, a, addr, sendMsg(addr))
	// The simulated transaction has an empty signature slot. Its byte and
	// verification gas must still cover a complete leanSPHINCS envelope.
	var unsigned txtypes.TxRaw
	require.NoError(t, proto.Unmarshal(raw, &unsigned))
	unsigned.Signatures[0] = nil
	stub, err := proto.Marshal(&unsigned)
	require.NoError(t, err)
	estimate, _, err := a.Simulate(stub)
	require.NoError(t, err)
	require.GreaterOrEqual(t, estimate.GasUsed, lean.VerifyGas+uint64(len(raw))*appconsts.TxSizeCostPerByte)
	decoded, err := a.GetTxConfig().TxDecoder()(raw)
	require.NoError(t, err)
	run := func(chain string, version uint64) error {
		params := app.DefaultConsensusParams()
		params.Version.App = version
		ctx, _ := uncachedContext(a).WithChainID(chain).WithConsensusParams(*params).WithTxBytes(raw).CacheContext()
		_, err := a.AnteHandler()(ctx, decoded, false)
		return err
	}
	require.NoError(t, run(testutil.ChainID, 13))
	require.Error(t, run(testutil.ChainID, 12))
	require.Error(t, run("celestia", 13))
	tampered := bytes.Clone(raw)
	tampered[len(raw)-1] ^= 1
	check, err := a.CheckTx(&abci.RequestCheckTx{Tx: tampered})
	require.NoError(t, err)
	require.NotEqual(t, abci.CodeTypeOK, check.Code)
	require.Equal(t, abci.ResponseProcessProposal_REJECT, preverifyProposalStatus(t, a, [][]byte{tampered}))
	acceptWalletTx(t, a, addr, raw)
	require.True(t, key.pub.Equals(committedAccount(a, addr).GetPubKey()))
}
