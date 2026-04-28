// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24;

import {FROSTVerifier} from "./FROSTVerifier.sol";

/// @notice Simplified external interface for calling from Yul.
/// Takes fixed-size args to make ABI encoding trivial.
/// @dev sigHash is 32 bytes, signature is 65 bytes, groupPublicKey is 33 bytes.
contract FROSTVerifierSimple {
    /// @param sigHash 32-byte message hash
    /// @param sigR 32-byte R.x of FROST signature
    /// @param sigZ 32-byte z of FROST signature
    /// @param sigV parity byte (0 or 1)
    /// @param signer expected signer address
    function verify(
        bytes32 sigHash,
        bytes32 sigR,
        bytes32 sigZ,
        uint8 sigV,
        bytes32 pubkeyWord1, // first 32 bytes of pubkey
        uint8 pubkeyLastByte, // 33rd byte
        address signer
    ) external view returns (bool) {
        // Reconstruct signature: R.x(32) || z(32) || v(1) = 65 bytes
        bytes memory signature = abi.encodePacked(sigR, sigZ, sigV);

        // Reconstruct groupPublicKey: 33 bytes
        bytes memory groupPublicKey = abi.encodePacked(pubkeyWord1, pubkeyLastByte);

        // Reconstruct message
        bytes memory message = abi.encodePacked(sigHash);

        return FROSTVerifier.verify(message, signature, groupPublicKey, signer);
    }
}
