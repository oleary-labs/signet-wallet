/// @title SignetFrameAccount
/// @notice EIP-8141 frame-transaction account validated by FROST threshold Schnorr.
/// @dev Storage layout:
///   slot 0: signer address (20 bytes, right-aligned)
///   slot 1: groupPublicKey length (uint256, always 33)
///   slot 2: groupPublicKey first 32 bytes (left-aligned)
///   slot 3: groupPublicKey last byte (right-aligned, only low byte used)
///   slot 4: initialized flag (0 or 1)
///
/// External dependency:
///   FROSTVerifierSimple at 0x9caA517aD8fE2d1bF48Aa90a43922A585f8a5a39
///   verify(bytes32,bytes32,bytes32,uint8,bytes32,uint8,address) returns (bool)
///   selector: 0x42971784

object "SignetFrameAccount" {
code {
    datacopy(0, dataoffset("runtime"), datasize("runtime"))
    return(0, datasize("runtime"))
}

object "runtime" {
code {
    // receive() — accept ETH
    if iszero(calldatasize()) { stop() }
    if lt(calldatasize(), 4) { revert(0, 0) }

    let selector := shr(224, calldataload(0))

    switch selector

    // ── initialize(bytes,address) 0xcce2df03 ────────────────
    case 0xcce2df03 {
        // Revert if already initialized
        if sload(4) {
            mstore(0, shl(224, 0x08c379a0))
            mstore(4, 0x20)
            mstore(0x24, 19)
            mstore(0x44, "already initialized")
            revert(0, 0x64)
        }

        // ABI: initialize(bytes groupPublicKey, address signer)
        // calldata: [sel:4][bytesOffset:32][address:32]...[bytesLen:32][bytesData:33+]
        let bytesOffset := calldataload(4)
        let signerAddr := and(calldataload(0x24), 0xffffffffffffffffffffffffffffffffffffffff)
        let pubkeyLen := calldataload(add(4, bytesOffset))
        let pubkeyDataStart := add(add(4, bytesOffset), 0x20)

        // Store signer in slot 0
        sstore(0, signerAddr)
        // Store pubkey length in slot 1
        sstore(1, pubkeyLen)
        // Store first 32 bytes of pubkey in slot 2
        sstore(2, calldataload(pubkeyDataStart))
        // Store 33rd byte in slot 3
        sstore(3, shr(248, calldataload(add(pubkeyDataStart, 0x20))))
        // Set initialized
        sstore(4, 1)

        stop()
    }

    // ── verifyAndApprove(bytes signature) 0xef5b6174 ────────
    case 0xef5b6174 {
        // Read sigHash via TXPARAMLOAD(0x08, 0)
        let sigHash := verbatim_2i_1o(hex"B0", 0x08, 0)

        // Decode signature from calldata
        // calldata: [sel:4][bytesOffset:32][bytesLen:32][bytesData:65]
        let sigBytesOffset := calldataload(4)
        let sigLen := calldataload(add(4, sigBytesOffset))
        let sigDataStart := add(add(4, sigBytesOffset), 0x20)

        // Read signature components (65 bytes: R.x[32] || z[32] || v[1])
        let sigR := calldataload(sigDataStart)
        let sigZ := calldataload(add(sigDataStart, 0x20))
        let sigV := shr(248, calldataload(add(sigDataStart, 0x40)))

        // Read group public key from storage
        let pubkeyWord1 := sload(2)  // first 32 bytes
        let pubkeyLastByte := sload(3)  // 33rd byte

        // Read signer from storage
        let signerAddr := sload(0)

        // Build calldata for FROSTVerifierSimple.verify(
        //   bytes32 sigHash, bytes32 sigR, bytes32 sigZ, uint8 sigV,
        //   bytes32 pubkeyWord1, uint8 pubkeyLastByte, address signer
        // )
        // All fixed-size: selector + 7 * 32 = 228 bytes
        mstore(0x00, shl(224, 0x42971784))
        mstore(0x04, sigHash)
        mstore(0x24, sigR)
        mstore(0x44, sigZ)
        mstore(0x64, sigV)
        mstore(0x84, pubkeyWord1)
        mstore(0xa4, pubkeyLastByte)
        mstore(0xc4, signerAddr)

        // STATICCALL FROSTVerifierSimple (228 bytes calldata, 32 bytes return)
        let verifier := 0x9caA517aD8fE2d1bF48Aa90a43922A585f8a5a39
        let ok := staticcall(gas(), verifier, 0, 0xe4, 0, 0x20)

        if iszero(ok) {
            returndatacopy(0, 0, returndatasize())
            revert(0, returndatasize())
        }

        // Check bool result
        if iszero(mload(0)) {
            mstore(0, shl(224, 0x08c379a0))
            mstore(4, 0x20)
            mstore(0x24, 17)
            mstore(0x44, "invalid signature")
            revert(0, 0x64)
        }

        // APPROVE(offset=0, length=0, scope=2)
        // scope=3 (combined sender+payer) — must match mode bits 8-9
        verbatim_3i_0o(hex"AA", 0, 0, 3)
    }

    // ── execute(address,uint256,bytes) 0xb61d27f6 ───────────
    case 0xb61d27f6 {
        // onlySelf: msg.sender must be address(this) (SENDER frame)
        if iszero(eq(caller(), address())) { revert(0, 0) }

        let to := and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff)
        let value := calldataload(0x24)
        let dataOffset := calldataload(0x44)
        let dataLen := calldataload(add(4, dataOffset))
        let dataStart := add(add(4, dataOffset), 0x20)

        calldatacopy(0, dataStart, dataLen)

        let ok := call(gas(), to, value, 0, dataLen, 0, 0)
        if iszero(ok) {
            returndatacopy(0, 0, returndatasize())
            revert(0, returndatasize())
        }
        returndatacopy(0, 0, returndatasize())
        return(0, returndatasize())
    }

    // ── signer() 0x238ac933 ────────────────────────────────
    case 0x238ac933 {
        mstore(0, sload(0))
        return(0, 0x20)
    }

    // ── groupPublicKey() 0x5b0b6bac ────────────────────────
    case 0x5b0b6bac {
        // Return as ABI-encoded bytes
        mstore(0x00, 0x20)       // offset
        mstore(0x20, 33)         // length
        mstore(0x40, sload(2))   // first 32 bytes
        // Put 33rd byte at position 0x60 (left-aligned)
        mstore(0x60, shl(248, sload(3)))
        return(0, 0x80)
    }

    // ── initialized() 0x158ef93e ───────────────────────────
    case 0x158ef93e {
        mstore(0, sload(4))
        return(0, 0x20)
    }

    default { revert(0, 0) }
}
}
}
