// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QuantaAccount, PackedUserOperation} from "../src/QuantaAccount.sol";
import {QuantaPaymaster} from "../src/QuantaPaymaster.sol";

contract QuantaPaymasterTest is Test {
    address constant ENTRY_POINT = address(0x4337);
    address constant RELAYER = address(0xFE96);
    QuantaAccount account;
    QuantaPaymaster paymaster;

    function setUp() public {
        account = new QuantaAccount(ENTRY_POINT, keccak256("root"), keccak256("seed"), 12);
        paymaster = new QuantaPaymaster(ENTRY_POINT, address(account).codehash, RELAYER);
        _giveDevice(address(account));
    }

    /// keys is mapping slot 0; keys[1]: word 0 is the root, word 2 packs nextLeaf and height.
    function _giveDevice(address a) internal {
        bytes32 base = keccak256(abi.encode(uint256(1), uint256(0)));
        vm.store(a, base, bytes32(uint256(1)));
        vm.store(a, bytes32(uint256(base) + 2), bytes32(uint256(10) << 32));
    }

    function _reset() internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = 0; // lane 0
        op.signature = abi.encode(uint256(0), uint256(5)); // slot 0
        op.callData = paymaster.resetCallData(address(account));
        op.accountGasLimits = bytes32((uint256(350_000) << 128) | 500_000);
        op.preVerificationGas = 150_000;
        op.gasFees = bytes32((uint256(0) << 128) | 127 gwei);
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(60_000));
    }

    /// The op is built by the caller first, so the prank is not spent on a view call.
    function _validate(PackedUserOperation memory op) internal returns (uint256 v) {
        vm.prank(ENTRY_POINT, RELAYER);
        (, v) = paymaster.validatePaymasterUserOp(op, bytes32(0), 0);
    }

    function test_RefusesBundlesNotSentByTheRelayer() public {
        PackedUserOperation memory op = _reset();
        vm.prank(ENTRY_POINT, address(0xBAD));
        (, uint256 v) = paymaster.validatePaymasterUserOp(op, bytes32(0), 0);
        assertEq(v, 1);
    }

    function test_PaysForARecoveryReset() public {
        PackedUserOperation memory op = _reset();
        assertEq(_validate(op), 0);
    }

    function test_DeviceInTheLastSlotStaysUnderTheGasCap() public {
        vm.store(address(account), keccak256(abi.encode(uint256(1), uint256(0))), bytes32(0));
        // keys[15]: root (word 0) and height 10 in word 2, so remainingSignatures is non zero.
        bytes32 base = keccak256(abi.encode(uint256(15), uint256(0)));
        vm.store(address(account), base, bytes32(uint256(1)));
        vm.store(address(account), bytes32(uint256(base) + 2), bytes32(uint256(10) << 32));
        PackedUserOperation memory op = _reset();
        vm.prank(ENTRY_POINT, RELAYER);
        uint256 g = gasleft();
        (, uint256 v) = paymaster.validatePaymasterUserOp(op, bytes32(0), 0);
        uint256 used = g - gasleft();
        assertEq(v, 0);
        emit log_named_uint("paymaster validation gas, device in slot 15", used);
        assertLt(used, paymaster.MAX_PAYMASTER_VERIFICATION_GAS());
    }

    function test_RefusesAnythingElse() public {
        PackedUserOperation memory op;

        op = _reset();
        op.signature = abi.encode(uint256(1), uint256(5));
        assertEq(_validate(op), 1, "device signer");

        op = _reset();
        op.nonce = uint256(1) << 64;
        assertEq(_validate(op), 1, "lane");

        op = _reset();
        op.callData = bytes.concat(op.callData, hex"00");
        assertEq(_validate(op), 1, "call data");

        op = _reset();
        op.initCode = hex"01";
        assertEq(_validate(op), 1, "deployment");

        op = _reset();
        op.gasFees = bytes32((uint256(1) << 128) | 127 gwei);
        assertEq(_validate(op), 1, "priority fee");

        op = _reset();
        op.preVerificationGas = 500_000;
        assertEq(_validate(op), 1, "preVerificationGas");

        op = _reset();
        op.accountGasLimits = bytes32((uint256(350_000) << 128) | 2_000_000);
        assertEq(_validate(op), 1, "call gas");

        op = _reset();
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(1_000));
        assertEq(_validate(op), 1, "postOp gas too low to record the reset");

        op = _reset();
        op.gasFees = bytes32(uint256(300 gwei));
        assertEq(_validate(op), 1, "max fee");

        op = _reset();
        op.accountGasLimits = bytes32((uint256(350_000) << 128) | 1);
        assertEq(_validate(op), 1, "call gas too low to remove every device");
    }

    function test_RefusesAccountsWithoutDevices() public {
        QuantaAccount empty = new QuantaAccount(ENTRY_POINT, keccak256("r2"), keccak256("s2"), 12);
        PackedUserOperation memory op = _reset();
        op.sender = address(empty);
        op.callData = paymaster.resetCallData(address(empty));
        assertEq(_validate(op), 1);
    }

    function test_OneResetPerBundle() public {
        // Both validations in one transaction, as handleOps does: a helper plays the EntryPoint.
        BundleSim sim = new BundleSim();
        QuantaPaymaster pm = new QuantaPaymaster(address(sim), address(account).codehash, RELAYER);
        PackedUserOperation memory a = _reset();
        a.callData = pm.resetCallData(address(account));
        a.paymasterAndData = abi.encodePacked(address(pm), uint128(100_000), uint128(60_000));
        PackedUserOperation memory b = a;
        vm.prank(address(this), RELAYER);
        (uint256 first, uint256 second) = sim.validateTwice(pm, a, b);
        assertEq(first, 0);
        assertEq(second, 1, "second reset in the same bundle");
    }

    function test_OnePaidResetPerInterval() public {
        vm.warp(1_000_000);
        PackedUserOperation memory op = _reset();
        vm.prank(ENTRY_POINT, RELAYER);
        (bytes memory context,) = paymaster.validatePaymasterUserOp(op, bytes32(0), 0);
        vm.prank(ENTRY_POINT, RELAYER);
        paymaster.postOp(0, context, 0, 0);
        op = _reset();
        assertEq(_validate(op), (uint256(1_000_000) + 30 days) << 208);
    }

    function test_OnlyEntryPoint() public {
        PackedUserOperation memory op = _reset();
        vm.expectRevert(QuantaPaymaster.NotEntryPoint.selector);
        paymaster.validatePaymasterUserOp(op, bytes32(0), 0);
        vm.expectRevert(QuantaPaymaster.NotEntryPoint.selector);
        paymaster.postOp(0, abi.encode(address(account)), 0, 0);
    }
}

/// Calls the paymaster twice within one transaction, the way an EntryPoint
/// validates every op of a bundle before executing any.
contract BundleSim {
    function validateTwice(QuantaPaymaster pm, PackedUserOperation calldata a, PackedUserOperation calldata b)
        external
        returns (uint256 first, uint256 second)
    {
        (, first) = pm.validatePaymasterUserOp(a, bytes32(0), 0);
        (, second) = pm.validatePaymasterUserOp(b, bytes32(0), 0);
    }
}
