package app_test

import (
	"testing"

	sdkmath "cosmossdk.io/math"
	txsigning "cosmossdk.io/x/tx/signing"
	"github.com/celestiaorg/celestia-app/v13/app"
	"github.com/celestiaorg/celestia-app/v13/pkg/appconsts"
	"github.com/celestiaorg/celestia-app/v13/pkg/tx/eip712"
	testutil "github.com/celestiaorg/celestia-app/v13/test/util"
	"github.com/celestiaorg/celestia-app/v13/test/util/genesis"
	abci "github.com/cometbft/cometbft/abci/types"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	sdk "github.com/cosmos/cosmos-sdk/types"
	signingtypes "github.com/cosmos/cosmos-sdk/types/tx/signing"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
	banktypes "github.com/cosmos/cosmos-sdk/x/bank/types"
	gethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

// Port of Damian Nolan's ABCI test (8aa8e5a93) using the v13 proposal
// builder and explicit key. Exercise both cold and warmed verification.
func TestEIP712TxABCIPaths(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		a, raw := setupEIP712AppAndTx(t, tamper)
		check, err := a.CheckTx(&abci.RequestCheckTx{Tx: raw})
		require.NoError(t, err)
		require.Equal(t, !tamper, check.Code == abci.CodeTypeOK, check.Log)
		req := processProposalRequest(t, a, [][]byte{raw})
		prepared, err := a.PrepareProposal(&abci.RequestPrepareProposal{
			Txs: req.Txs, Height: req.Height, Time: req.Time,
		})
		require.NoError(t, err)
		if tamper {
			require.Empty(t, prepared.Txs)
		} else {
			require.Equal(t, [][]byte{raw}, prepared.Txs)
		}
		processed, err := a.ProcessProposal(req)
		require.NoError(t, err)
		require.Equal(t, !tamper, processed.Status == abci.ResponseProcessProposal_ACCEPT)

		// A fresh app cannot reuse a cached signature or optimistic execution.
		fresh, _ := setupEIP712AppAndTx(t, tamper)
		result, err := fresh.FinalizeBlock(&abci.RequestFinalizeBlock{
			Time: req.Time, Height: req.Height, Txs: [][]byte{raw}, Hash: req.Hash,
		})
		require.NoError(t, err)
		require.Len(t, result.TxResults, 1)
		require.Equal(t, !tamper, result.TxResults[0].Code == abci.CodeTypeOK, result.TxResults[0].Log)
		if !tamper {
			_, err = fresh.Commit()
			require.NoError(t, err)
			replay, err := fresh.CheckTx(&abci.RequestCheckTx{Tx: raw})
			require.NoError(t, err)
			require.NotZero(t, replay.Code)
			balance := fresh.BankKeeper.GetBalance(uncachedContext(fresh), sdk.AccAddress("eip712-recipient-adr"), appconsts.BondDenom)
			require.Equal(t, "1", balance.Amount.String())
		}
	}
}

func setupEIP712AppAndTx(t *testing.T, tamperSignature bool) (*app.App, []byte) {
	t.Helper()

	priv, err := gethcrypto.HexToECDSA("4c0883a69102937d6231471b5dbb6204fe512961708279b727a63ca9b9a4b4f3")
	require.NoError(t, err)
	pubKey := &secp256k1.PubKey{Key: gethcrypto.CompressPubkey(&priv.PublicKey)}
	signer := sdk.AccAddress(pubKey.Address())

	testApp := testutil.NewTestApp()
	genesisState, valSet, _ := testutil.GenesisStateWithSingleValidator(testApp)
	initialBalance := sdk.NewCoin(appconsts.BondDenom, sdkmath.NewInt(1000000000))
	genesisState = genesis.FundAccounts(
		testApp.AppCodec(),
		[]sdk.AccAddress{signer},
		initialBalance,
	)(genesisState)
	var bankGenesis banktypes.GenesisState
	testApp.AppCodec().MustUnmarshalJSON(genesisState[banktypes.ModuleName], &bankGenesis)
	bankGenesis.Supply = bankGenesis.Supply.Add(initialBalance)
	genesisState[banktypes.ModuleName] = testApp.AppCodec().MustMarshalJSON(&bankGenesis)
	testApp = testutil.InitialiseTestAppWithGenesis(testApp, app.DefaultConsensusParams(), genesisState)
	_, err = testApp.FinalizeBlock(&abci.RequestFinalizeBlock{
		Time:               testutil.GenesisTime,
		Height:             testApp.LastBlockHeight() + 1,
		Hash:               testApp.LastCommitID().Hash,
		NextValidatorsHash: valSet.Hash(),
	})
	require.NoError(t, err)
	_, err = testApp.Commit()
	require.NoError(t, err)

	ctx := testApp.NewUncachedContext(false, tmproto.Header{ChainID: testutil.ChainID})
	acc := testApp.AccountKeeper.GetAccount(ctx, signer)
	require.NotNil(t, acc)

	txBuilder := testApp.GetTxConfig().NewTxBuilder()
	recipient := sdk.AccAddress([]byte("eip712-recipient-adr"))
	msg := banktypes.NewMsgSend(
		signer,
		recipient,
		sdk.NewCoins(sdk.NewInt64Coin(appconsts.BondDenom, 1)),
	)
	require.NoError(t, txBuilder.SetMsgs(msg))
	txBuilder.SetGasLimit(200000)
	txBuilder.SetFeeAmount(sdk.NewCoins(sdk.NewInt64Coin(appconsts.BondDenom, 1000)))
	sig := signingtypes.SignatureV2{
		PubKey:   pubKey,
		Data:     &signingtypes.SingleSignatureData{SignMode: eip712.Mode},
		Sequence: acc.GetSequence(),
	}
	require.NoError(t, txBuilder.SetSignatures(sig))

	txData := txBuilder.GetTx().(authsigning.V2AdaptableTx).GetSigningTxData()
	signerData := txsigning.SignerData{
		Address:       signer.String(),
		ChainID:       testutil.ChainID,
		AccountNumber: acc.GetAccountNumber(),
		Sequence:      acc.GetSequence(),
	}
	digest, err := eip712.Digest(signerData, txData, pubKey)
	require.NoError(t, err)
	ethSig, err := gethcrypto.Sign(digest, priv)
	require.NoError(t, err)
	if tamperSignature {
		ethSig[0] ^= 1
	}
	sig.Data.(*signingtypes.SingleSignatureData).Signature = ethSig[:64]
	require.NoError(t, txBuilder.SetSignatures(sig))

	txBytes, err := testApp.GetTxConfig().TxEncoder()(txBuilder.GetTx())
	require.NoError(t, err)
	return testApp, txBytes
}

// A cached signature is still subject to the network and app version gates.
func TestEIP712DevnetGate(t *testing.T) {
	a, raw := setupEIP712AppAndTx(t, false)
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
	require.ErrorContains(t, run(testutil.ChainID, 12), "EIP-712 requires v13")
	require.Error(t, run(appconsts.MainnetChainID, 13))
	require.Error(t, run(appconsts.MochaChainID, 13))
}
