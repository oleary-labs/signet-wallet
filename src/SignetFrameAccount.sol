// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {FROSTVerifier} from "./FROSTVerifier.sol";
import {FrameOps} from "./FrameOps.sol";

/// @title SignetFrameAccount
/// @notice EIP-8141 frame-transaction account validated by FROST threshold Schnorr signatures.
///
/// In a frame transaction, this contract is the target of a VERIFY frame.
/// The FROST signature (65 bytes) is passed as calldata via verifyAndApprove().
/// The sigHash is read via TXPARAMLOAD(0x08) — keccak256(0x06 || rlp(tx)) with
/// VERIFY frame data elided per the EIP-8141 spec.
///
/// Usage (self-pay):
///   frames = [
///     VERIFY(target=this, data=abi.encodeCall(verifyAndApprove, (frostSig)))
///     SENDER(target=this, data=abi.encodeCall(execute, (dest, value, calldata)))
///   ]
contract SignetFrameAccount {
    /// @notice The signer address: keccak256(uncompressed group public key)[12:].
    address public signer;

    /// @notice The 33-byte compressed secp256k1 group public key.
    bytes public groupPublicKey;

    /// @notice Whether initialize() has been called.
    bool public initialized;

    error OnlySelf();
    error InvalidSignature();
    error AlreadyInitialized();

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    /// @notice Post-deployment initializer.
    function initialize(bytes calldata _groupPublicKey, address _signer) external {
        if (initialized) revert AlreadyInitialized();
        groupPublicKey = _groupPublicKey;
        signer = _signer;
        initialized = true;
    }

    /// @notice VERIFY handler: verify FROST signature and approve as both sender and payer.
    /// @param signature 65-byte FROST Schnorr signature (R.x || z || v)
    function verifyAndApprove(bytes calldata signature) external {
        bytes32 sigHash = bytes32(FrameOps.txParamLoad(0x08, 0));

        if (!FROSTVerifier.verify(
            abi.encodePacked(sigHash),
            signature,
            groupPublicKey,
            signer
        )) {
            revert InvalidSignature();
        }

        FrameOps.approve(0, 0, 2); // scope=2 (combined sender+payer on ethrex)
    }

    /// @notice Execute a call. Only callable via SENDER frame (msg.sender == address(this)).
    function execute(address dest, uint256 value, bytes calldata data) external onlySelf {
        (bool ok, bytes memory result) = dest.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
    }

    /// @notice Rotate the signer. Only callable by the account itself (via execute).
    function rotateSigner(bytes calldata newGroupPublicKey, address newSigner) external onlySelf {
        groupPublicKey = newGroupPublicKey;
        signer = newSigner;
    }

    receive() external payable {}
}
