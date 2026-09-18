// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SignetAccount} from "./SignetAccount.sol";
import {Secp256k1} from "./Secp256k1.sol";

/// @title SignetAccountFactory
/// @notice CREATE2 factory for SignetAccount.
///
/// Callers supply only the 33-byte compressed secp256k1 group public key; the
/// account decompresses it on-chain to derive the Ethereum signer address
/// (keccak256(uncompressed_x || uncompressed_y)[12:]), so no separately
/// computed address is required. Keys that are not valid curve points revert.
///
/// The same (entryPoint, groupPublicKey, salt) triple always produces the same
/// counterfactual address. Calling createAccount a second time with the same
/// args is a no-op that returns the already-deployed account.
///
/// The address is bound to the key the account was created with. After a
/// SignetAccount.rotateSigner, getAddress for the new key returns a different
/// (undeployed) address, not the rotated account.
contract SignetAccountFactory {
    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    event AccountCreated(address indexed account, bytes groupPublicKey, uint256 salt);

    // -------------------------------------------------------------------------
    // External
    // -------------------------------------------------------------------------

    /// @notice Deploy the SignetAccount for (entryPoint, groupPublicKey, salt),
    ///         or return the existing one if it was already deployed.
    /// @param entryPoint     ERC-4337 EntryPoint address.
    /// @param groupPublicKey 33-byte compressed secp256k1 group public key.
    /// @param salt           CREATE2 salt — use 0 for a single account per key.
    function createAccount(
        address entryPoint,
        bytes calldata groupPublicKey,
        uint256 salt
    ) external returns (SignetAccount account) {
        address predicted = _predict(_initcodeHash(entryPoint, groupPublicKey), salt);

        if (predicted.code.length > 0) {
            return SignetAccount(payable(predicted));
        }

        account = new SignetAccount{salt: bytes32(salt)}(entryPoint, groupPublicKey);
        emit AccountCreated(address(account), groupPublicKey, salt);
    }

    /// @notice Compute the counterfactual address for a SignetAccount before deployment.
    ///         Fund this address with ETH before the first UserOp to cover prefunding.
    ///         Reverts for an invalid key, which could never be deployed.
    function getAddress(
        address entryPoint,
        bytes calldata groupPublicKey,
        uint256 salt
    ) external view returns (address) {
        Secp256k1.signerAddress(groupPublicKey);
        return _predict(_initcodeHash(entryPoint, groupPublicKey), salt);
    }

    // -------------------------------------------------------------------------
    // Internal
    // -------------------------------------------------------------------------

    /// @dev Compute keccak256 of (creationCode || abi.encode(constructor args)).
    ///      This is the initcode hash used in the CREATE2 address formula.
    function _initcodeHash(
        address entryPoint,
        bytes calldata groupPublicKey
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            type(SignetAccount).creationCode,
            abi.encode(entryPoint, groupPublicKey)
        ));
    }

    /// @dev Standard CREATE2 address: keccak256(0xff || factory || salt || initcodeHash)[12:].
    function _predict(bytes32 initcodeHash, uint256 salt) internal view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(
            bytes1(0xff),
            address(this),
            bytes32(salt),
            initcodeHash
        )))));
    }
}
