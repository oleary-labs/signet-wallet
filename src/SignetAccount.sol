// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {IAccount, PackedUserOperation} from "./interfaces/IAccount.sol";
import {FROSTVerifier} from "./FROSTVerifier.sol";
import {Secp256k1} from "./Secp256k1.sol";

/// @title SignetAccount
/// @notice ERC-4337 smart account that validates operations using FROST threshold Schnorr
/// signatures (RFC 9591). The account stores the 33-byte compressed group public key and
/// derives the signer address from it.
///
/// Usage with ERC-4337:
/// 1. Deploy via factory with entryPoint and groupPublicKey
/// 2. The FROST signing group produces a Schnorr signature on the userOpHash
/// 3. The signature (65 bytes: R.x || z || v) is placed in userOp.signature
/// 4. EntryPoint calls validateUserOp, which verifies via RFC 9591 challenge + ecrecover
///
/// @dev Minimal reference implementation for research.
contract SignetAccount is IAccount {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    /// @notice The ERC-4337 EntryPoint that may call validateUserOp.
    address public immutable entryPoint;

    /// @notice The signer address: keccak256(uncompressed group public key)[12:].
    address public signer;

    /// @notice The 33-byte compressed secp256k1 group public key.
    /// Required for RFC 9591 challenge computation.
    bytes public groupPublicKey;

    /// @notice Emitted at construction and on every rotation.
    event SignerSet(address indexed signer, bytes groupPublicKey);

    error OnlyEntryPoint();
    error OnlySelf();

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    /// @dev The signer is always derived from the key, never supplied, so the two
    ///      cannot disagree (a mismatch would make every signature fail).
    constructor(address _entryPoint, bytes memory _groupPublicKey) {
        entryPoint = _entryPoint;
        _setSigner(_groupPublicKey);
    }

    /// @inheritdoc IAccount
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external onlyEntryPoint returns (uint256 validationData) {
        validationData = _validateSignature(userOp, userOpHash);
        _payPrefund(missingAccountFunds);
    }

    /// @notice Execute a call. Only callable by EntryPoint.
    function execute(address dest, uint256 value, bytes calldata data) external onlyEntryPoint {
        (bool ok, bytes memory result) = dest.call{value: value}(data);
        if (!ok) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
    }

    /// @notice Rotate to a new FROST group key. Only callable by the account itself
    ///         (via execute), so the current key must authorize it. Reverts unless
    ///         the new key is a valid compressed secp256k1 point.
    /// @dev The account address does not change: SignetAccountFactory.getAddress
    ///      for the new key will NOT return this account.
    function rotateSigner(bytes calldata newGroupPublicKey) external onlySelf {
        _setSigner(newGroupPublicKey);
    }

    function _setSigner(bytes memory key) internal {
        address derived = Secp256k1.signerAddress(key);
        groupPublicKey = key;
        signer = derived;
        emit SignerSet(derived, key);
    }

    /// @dev Validate the FROST Schnorr signature in the user operation.
    function _validateSignature(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash
    ) internal view returns (uint256) {
        // FROST signs the raw message bytes (the 32-byte userOpHash).
        if (FROSTVerifier.verify(abi.encodePacked(userOpHash), userOp.signature, groupPublicKey, signer)) {
            return 0;
        }
        return SIG_VALIDATION_FAILED;
    }

    /// @dev Pay the EntryPoint the required prefund.
    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds > 0) {
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    receive() external payable {}
}
