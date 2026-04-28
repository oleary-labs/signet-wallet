// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title FrameOps
/// @notice Solidity wrappers for EIP-8141 Frame Transaction opcodes.
/// @dev These opcodes are not recognized by solc. We use `verbatim` in Yul
/// assembly to emit the raw opcode bytes. Requires compilation with --via-ir.
library FrameOps {
    /// @notice APPROVE (0xAA) — Approve the current frame transaction.
    /// @param offset Memory offset of return data
    /// @param length Length of return data
    /// @param scope Approval scope (0=sender, 1=payer, 2=both)
    function approve(uint256 offset, uint256 length, uint256 scope) internal {
        assembly {
            verbatim_3i_0o(hex"AA", offset, length, scope)
        }
    }

    /// @notice TXPARAMLOAD (0xB0) — Load a transaction parameter as a 32-byte word.
    /// @param paramId The parameter identifier (0x08 = sigHash)
    /// @param index For per-frame parameters, the frame index
    /// @return result The parameter value as a uint256
    function txParamLoad(uint256 paramId, uint256 index) internal view returns (uint256 result) {
        assembly {
            result := verbatim_2i_1o(hex"B0", paramId, index)
        }
    }
}
