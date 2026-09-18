// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "forge-std/Test.sol";
import {SignetAccount} from "../src/SignetAccount.sol";
import {SignetAccountFactory} from "../src/SignetAccountFactory.sol";
import {Secp256k1} from "../src/Secp256k1.sol";

contract SignetAccountFactoryTest is Test {
    SignetAccountFactory factory;
    address entryPoint;

    // 0x02 (even y) and 0x03 (odd y) keys with known signer addresses, from
    // FROSTVerifier.t.sol and test/testdata/frost_vector.json respectively.
    bytes constant KEY_EVEN = hex"023f7604a1c4b0d0d27fa514d44e641e13ccb8f24598e4e702e502026a9ea5c92e";
    address constant SIGNER_EVEN = 0xaAF830452688305749D3e306eB54095C7411d276;
    bytes constant KEY_ODD = hex"03ba81688507e7e2e2f29c90aebe66cc05aef00ad25fb79a8f2989fa7aab81ba8f";
    address constant SIGNER_ODD = 0xd051c8072cc737D4F4EF99B0Cc84A6e7C17F809C;

    function setUp() public {
        factory = new SignetAccountFactory();
        entryPoint = makeAddr("entryPoint");
    }

    function testCreateAccountMatchesGetAddress() public {
        address predicted = factory.getAddress(entryPoint, KEY_EVEN, 0);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(true, false, false, true, address(factory));
        emit SignetAccountFactory.AccountCreated(predicted, KEY_EVEN, 0);
        SignetAccount account = factory.createAccount(entryPoint, KEY_EVEN, 0);

        assertEq(address(account), predicted);
        assertEq(account.entryPoint(), entryPoint);
        assertEq(account.signer(), SIGNER_EVEN);
        assertEq(account.groupPublicKey(), KEY_EVEN);
    }

    function testDerivesSignerForBothParities() public {
        assertEq(factory.createAccount(entryPoint, KEY_EVEN, 0).signer(), SIGNER_EVEN);
        assertEq(factory.createAccount(entryPoint, KEY_ODD, 0).signer(), SIGNER_ODD);
    }

    function testCreateAccountIsIdempotent() public {
        address first = address(factory.createAccount(entryPoint, KEY_EVEN, 0));
        vm.recordLogs();
        address second = address(factory.createAccount(entryPoint, KEY_EVEN, 0));
        assertEq(first, second);
        assertEq(vm.getRecordedLogs().length, 0, "no second AccountCreated");
    }

    function testAddressDependsOnKeySaltAndEntryPoint() public {
        address base = factory.getAddress(entryPoint, KEY_EVEN, 0);
        assertTrue(base != factory.getAddress(entryPoint, KEY_ODD, 0));
        assertTrue(base != factory.getAddress(entryPoint, KEY_EVEN, 1));
        assertTrue(base != factory.getAddress(makeAddr("otherEntryPoint"), KEY_EVEN, 0));
    }

    function testRejectsInvalidKeys() public {
        bytes[5] memory bad = [
            bytes(""),
            hex"023f7604a1c4b0d0d27fa514d44e641e13ccb8f24598e4e702e502026a9ea5c9",        // 32 bytes
            hex"043f7604a1c4b0d0d27fa514d44e641e13ccb8f24598e4e702e502026a9ea5c92e",      // bad prefix
            hex"020000000000000000000000000000000000000000000000000000000000000000",      // x == 0
            hex"030000000000000000000000000000000000000000000000000000000000000005"       // x not on curve
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            vm.expectRevert(Secp256k1.InvalidPublicKey.selector);
            factory.getAddress(entryPoint, bad[i], 0);
            vm.expectRevert(Secp256k1.InvalidPublicKey.selector);
            factory.createAccount(entryPoint, bad[i], 0);
        }
    }
}
