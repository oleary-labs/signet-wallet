// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title Secp256k1
/// @notice Compressed secp256k1 public key handling shared by SignetAccount and
///         SignetAccountFactory.
library Secp256k1 {
    /// @dev secp256k1 field prime.
    uint256 private constant P =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    /// @dev Exponent for the modular square root: (P + 1) / 4.
    ///      Valid because P ≡ 3 (mod 4), so sqrt(a) mod P = a^((P+1)/4) mod P.
    uint256 private constant SQRT_EXP =
        0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBFFFFF0C;

    error InvalidPublicKey();

    /// @notice Decompress a 33-byte secp256k1 key and return the Ethereum signer
    ///         address: keccak256(uncompressed_x || uncompressed_y)[12:].
    ///         Reverts with InvalidPublicKey unless the key is a well-formed
    ///         compressed encoding of a point on the curve.
    ///
    ///      Decompression: given prefix ∈ {0x02, 0x03} and x,
    ///        y = sqrt(x³ + 7) mod P, choosing the root that matches the prefix parity.
    function signerAddress(bytes memory key) internal view returns (address) {
        if (key.length != 33) revert InvalidPublicKey();
        uint8 prefix = uint8(key[0]);
        if (prefix != 0x02 && prefix != 0x03) revert InvalidPublicKey();

        uint256 px;
        assembly { px := mload(add(key, 33)) }
        if (px == 0 || px >= P) revert InvalidPublicKey();

        // y² = x³ + 7 mod P
        uint256 rhs = addmod(mulmod(mulmod(px, px, P), px, P), 7, P);
        uint256 py = _modexp(rhs, SQRT_EXP, P);

        // Only half of all x values are on the curve; for the rest the "root"
        // above is meaningless and would yield an address no key controls.
        if (mulmod(py, py, P) != rhs) revert InvalidPublicKey();

        // Select the root whose parity matches the prefix byte (0x02 → even, 0x03 → odd).
        if ((py & 1) != (prefix & 1)) {
            py = P - py;
        }

        return address(uint160(uint256(keccak256(abi.encodePacked(px, py)))));
    }

    /// @dev Modular exponentiation via the precompile at address 0x05.
    function _modexp(uint256 base, uint256 exp, uint256 mod) private view returns (uint256 result) {
        bytes memory input = abi.encodePacked(
            uint256(32), uint256(32), uint256(32), base, exp, mod
        );
        (bool ok, bytes memory output) = address(0x05).staticcall(input);
        require(ok && output.length >= 32, "Secp256k1: modexp failed");
        assembly { result := mload(add(output, 32)) }
    }
}
