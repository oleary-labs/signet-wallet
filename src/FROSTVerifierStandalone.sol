// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24;

import {FROSTVerifier} from "../src/FROSTVerifier.sol";

contract FROSTVerifierStandalone {
    function verify(
        bytes memory message,
        bytes memory signature,
        bytes memory groupPublicKey,
        address signer
    ) external view returns (bool) {
        return FROSTVerifier.verify(message, signature, groupPublicKey, signer);
    }
}
