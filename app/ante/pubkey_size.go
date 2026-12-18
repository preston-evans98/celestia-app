package ante

import (
	errorsmod "cosmossdk.io/errors"
	"github.com/celestiaorg/celestia-app/v12/pkg/tx/eip712"
	"github.com/cosmos/cosmos-sdk/crypto/keys/ed25519"
	lean "github.com/cosmos/cosmos-sdk/crypto/keys/leansphincs"
	"github.com/cosmos/cosmos-sdk/crypto/keys/multisig"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256k1"
	"github.com/cosmos/cosmos-sdk/crypto/keys/secp256r1"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	sdkerrors "github.com/cosmos/cosmos-sdk/types/errors"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	authsigning "github.com/cosmos/cosmos-sdk/x/auth/signing"
)

var _ sdk.AnteDecorator = PubKeySizeDecorator{}

// PubKeySizeDecorator rejects a tx whose signer infos carry a secp256k1 or
// ed25519 public key of the wrong length, an empty secp256r1 public key, or a
// multisig with a member of the wrong length or of a type the multisig cannot
// encode.
// The SDK's SetPubKeyDecorator calls PubKey.Address, which panics on such a
// key, so this decorator must run before it.
type PubKeySizeDecorator struct{}

func NewPubKeySizeDecorator() PubKeySizeDecorator {
	return PubKeySizeDecorator{}
}

func (PubKeySizeDecorator) AnteHandle(ctx sdk.Context, tx sdk.Tx, simulate bool, next sdk.AnteHandler) (sdk.Context, error) {
	sigTx, ok := tx.(authsigning.SigVerifiableTx)
	if !ok {
		return ctx, errorsmod.Wrap(sdkerrors.ErrTxDecode, "invalid tx type")
	}
	// Check wallet signer records before the SDK pairs keys with account
	// addresses. This also gates cached signatures, including on recheck.
	if wrapped, ok := tx.(interface{ GetProtoTx() *txtypes.Tx }); ok {
		infos := wrapped.GetProtoTx().GetAuthInfo().GetSignerInfos()
		for _, info := range infos {
			mode := info.GetModeInfo().GetSingle().GetMode()
			pqKey := info.GetPublicKey().GetTypeUrl() == lean.TypeURL
			if pqKey || mode == eip712.LeanMode {
				if !eip712.Enabled(ctx.ChainID()) || !pqKey || mode != eip712.LeanMode {
					return ctx, sdkerrors.ErrUnauthorized.Wrap("leanSPHINCS requires devnet signing mode 714")
				}
			}
			if eip712.IsMode(mode) && eip712.Enabled(ctx.ChainID()) &&
				(ctx.ConsensusParams().Version.GetApp() != 13 || len(infos) != 1 || info.PublicKey == nil) {
				return ctx, sdkerrors.ErrUnauthorized.Wrap("EIP-712 requires v13 and one explicit public key")
			}
		}
	}
	pubKeys, err := sigTx.GetPubKeys()
	if err != nil {
		return ctx, err
	}
	for i, pk := range pubKeys {
		// Simulations built without a keybase carry an empty secp256k1 key
		// (client/tx Factory.getSimPK). SetPubKeyDecorator never calls
		// Address on it when simulating, so let it through.
		if simulate && isEmptySecp256k1(pk) {
			continue
		}
		if err := validatePubKeySize(pk); err != nil {
			return ctx, errorsmod.Wrapf(sdkerrors.ErrInvalidPubKey, "signer index %d: %s", i, err)
		}
	}
	return next(ctx, tx, simulate)
}

// validatePubKeySize returns an error if pk, or any key nested in a multisig
// pk, is a secp256k1 or ed25519 key of the wrong length or an empty secp256r1
// key, or if a multisig member is not a secp256k1, ed25519 or multisig key.
// A nil pk (omitted because the account already has one) is valid.
func validatePubKeySize(pk cryptotypes.PubKey) error {
	switch k := pk.(type) {
	case *lean.PubKey:
		if len(k.GetKey()) != lean.PubKeySize {
			return errorsmod.Wrap(sdkerrors.ErrInvalidPubKey, "invalid leanSPHINCS public key size")
		}
	case nil:
		return nil
	case *secp256k1.PubKey:
		if k == nil || len(k.Key) != secp256k1.PubKeySize {
			return errorsmod.Wrapf(sdkerrors.ErrInvalidPubKey, "secp256k1 public key must be %d bytes", secp256k1.PubKeySize)
		}
	case *ed25519.PubKey:
		if k == nil || len(k.Key) != ed25519.PubKeySize {
			return errorsmod.Wrapf(sdkerrors.ErrInvalidPubKey, "ed25519 public key must be %d bytes", ed25519.PubKeySize)
		}
	case *secp256r1.PubKey:
		// Unmarshal checks the length of a non-empty key, but an empty key
		// leaves Key nil and Address dereferences it.
		if k == nil || k.Key == nil {
			return errorsmod.Wrap(sdkerrors.ErrInvalidPubKey, "empty secp256r1 public key")
		}
	case *multisig.LegacyAminoPubKey:
		if k == nil {
			return errorsmod.Wrap(sdkerrors.ErrInvalidPubKey, "nil multisig public key")
		}
		// Read the members directly: GetPubKeys panics on a member that did
		// not unpack to a public key.
		for _, member := range k.PubKeys {
			if member == nil {
				return errorsmod.Wrap(sdkerrors.ErrInvalidPubKey, "nil multisig member")
			}
			memberKey, ok := member.GetCachedValue().(cryptotypes.PubKey)
			if !ok {
				return errorsmod.Wrap(sdkerrors.ErrInvalidPubKey, "multisig member is not a public key")
			}
			if err := validateMultisigMember(memberKey); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateMultisigMember returns an error if pk cannot be a member of a
// multisig. The multisig's Address amino-encodes every member, and that codec
// only encodes secp256k1, ed25519 and multisig keys: any other member, such as
// a secp256r1 key, makes Address panic.
func validateMultisigMember(pk cryptotypes.PubKey) error {
	switch pk.(type) {
	case *secp256k1.PubKey, *ed25519.PubKey, *multisig.LegacyAminoPubKey:
		return validatePubKeySize(pk)
	default:
		return errorsmod.Wrapf(sdkerrors.ErrInvalidPubKey, "unsupported multisig member type %T", pk)
	}
}

func isEmptySecp256k1(pk cryptotypes.PubKey) bool {
	k, ok := pk.(*secp256k1.PubKey)
	return ok && k != nil && len(k.Key) == 0
}
