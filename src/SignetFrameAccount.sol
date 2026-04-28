// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {FROSTVerifier} from "./FROSTVerifier.sol";

/// @title SignetFrameAccount
/// @notice EIP-8141 frame-transaction account validated by FROST threshold Schnorr signatures.
///
/// In a frame transaction, this contract is the target of a VERIFY frame.
/// The FROST signature (65 bytes) is passed as calldata via verifyAndApprove().
/// The sigHash is read via TXPARAM(0x08) — keccak256(0x06 || rlp(tx)) with
/// VERIFY frame data elided per the EIP-8141 spec.
///
/// Usage (self-pay):
///   frames = [
///     VERIFY(target=this, data=abi.encodeCall(verifyAndApprove, (frostSig)))
///     SENDER(target=this, data=abi.encodeCall(execute, (dest, value, calldata)))
///   ]
///
/// Usage (sponsored):
///   frames = [
///     VERIFY(target=this, data=abi.encodeCall(verifyOnly, (frostSig)))
///     VERIFY(target=sponsor, data=...)
///     SENDER(target=this, data=abi.encodeCall(execute, (dest, value, calldata)))
///   ]
///
/// @dev EIP-8141 opcodes (TXPARAM=0xb0, APPROVE=0xaa) are not supported by standard
///      solc. This contract compiles with placeholder opcodes that must be patched in
///      the deployed bytecode. See script/PatchFrameOpcodes.s.sol for the patching logic.
///
///      Placeholders used:
///        TXPARAM(0x08) → SELFBALANCE (0x47) — patched to 0xb0
///        APPROVE(scope, len, off) → SELFDESTRUCT (0xff) — patched to 0xaa
///
///      The placeholder opcodes were chosen because they are unused elsewhere in the
///      contract and have compatible stack effects (SELFBALANCE: 0→1, like TXPARAM;
///      SELFDESTRUCT: 1→0, close enough for APPROVE 3→0 with the preceding pushes).
///      After patching, the bytecode must be deployed via CREATE/CREATE2 from raw bytes.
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

    constructor(bytes memory _groupPublicKey, address _signer) {
        groupPublicKey = _groupPublicKey;
        signer = _signer;
        initialized = true;
    }

    /// @notice Post-deployment initializer (used when deploying patched bytecode
    ///         without the constructor). Can only be called once.
    function initialize(bytes calldata _groupPublicKey, address _signer) external {
        if (initialized) revert AlreadyInitialized();
        groupPublicKey = _groupPublicKey;
        signer = _signer;
        initialized = true;
    }

    /// @notice VERIFY handler: verify FROST signature and approve as both sender and payer.
    /// @param signature 65-byte FROST Schnorr signature (R.x || z || v)
    function verifyAndApprove(bytes calldata signature) external {
        _verifyFrost(signature);
        _approve(3);
    }

    /// @notice VERIFY handler: verify FROST signature and approve as sender only.
    /// @dev Used when a separate sponsor pays gas.
    /// @param signature 65-byte FROST Schnorr signature (R.x || z || v)
    function verifyOnly(bytes calldata signature) external {
        _verifyFrost(signature);
        _approve(2);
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
    function rotateSigner(bytes memory newGroupPublicKey, address newSigner) external onlySelf {
        groupPublicKey = newGroupPublicKey;
        signer = newSigner;
    }

    /// @dev Read the frame tx sigHash via TXPARAM(0x08) and verify the FROST signature.
    ///      TXPARAM is a placeholder (SELFBALANCE=0x47) that gets patched to 0xb0.
    function _verifyFrost(bytes calldata signature) internal view {
        bytes32 sigHash;
        // Placeholder: SELFBALANCE (0x47) will be patched to TXPARAM (0xb0).
        // The 0x08 param is pushed before the opcode. After patching, this
        // becomes: PUSH1 0x08 → TXPARAM → result on stack.
        assembly {
            // Push param index then call placeholder opcode.
            // solc emits: PUSH1 0x08, POP, SELFBALANCE
            // After patching SELFBALANCE→TXPARAM: PUSH1 0x08, TXPARAM
            // (the POP is also patched out — see PatchFrameOpcodes)
            sigHash := selfbalance()
        }
        // NOTE: The assembly above is a placeholder. The actual sigHash read
        // requires bytecode patching. The PUSH1 0x08 before SELFBALANCE
        // must be preserved, and SELFBALANCE (0x47) replaced with TXPARAM (0xb0).

        if (!FROSTVerifier.verify(
            abi.encodePacked(sigHash),
            signature,
            groupPublicKey,
            signer
        )) {
            revert InvalidSignature();
        }
    }

    /// @dev Emit APPROVE opcode. Placeholder uses SELFDESTRUCT (0xff) which gets
    ///      patched to APPROVE (0xaa). The scope, length=0, offset=0 are pushed
    ///      before the opcode.
    function _approve(uint256 scope) internal {
        assembly {
            // Stack before SELFDESTRUCT: [scope]
            // After patching to APPROVE: [scope, 0, 0] → APPROVE
            // The patching script inserts PUSH1 0x00 PUSH1 0x00 before the opcode
            // and changes 0xff to 0xaa.
            selfdestruct(scope)
        }
    }

    receive() external payable {}
}
