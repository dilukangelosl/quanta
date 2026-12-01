// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QuantaAccount, PackedUserOperation} from "../src/QuantaAccount.sol";
import {QuantaPaymaster} from "../src/QuantaPaymaster.sol";

contract QuantaPaymasterTest is Test {
    address constant ENTRY_POINT = address(0x4337);
    QuantaAccount account;
    QuantaPaymaster paymaster;

    function setUp() public {
        account = new QuantaAccount(ENTRY_POINT, keccak256("root"), keccak256("seed"), 12);
        paymaster = new QuantaPaymaster(ENTRY_POINT, address(account).codehash);
    }

    function _reset() internal view returns (PackedUserOperation memory op) {
        op.sender = address(account);
        op.nonce = 0; // lane 0
        op.signature = abi.encode(uint256(0), uint256(5)); // slot 0
        op.callData = paymaster.resetCallData(address(account));
    }

    function _validate(PackedUserOperation memory op, uint256 maxCost) internal returns (uint256 v) {
        vm.prank(ENTRY_POINT); // op is built by the caller first, so this prank is not spent on a view call
        (, v) = paymaster.validatePaymasterUserOp(op, bytes32(0), maxCost);
    }

    function test_PaysForARecoveryReset() public {
        PackedUserOperation memory op = _reset();
        assertEq(_validate(op, 0.05 ether), 0);
    }

    function test_RefusesAnythingElse() public {
        PackedUserOperation memory op = _reset();
        op.signature = abi.encode(uint256(1), uint256(5)); // a device
        assertEq(_validate(op, 0.05 ether), 1, "device signer");

        op = _reset();
        op.nonce = uint256(1) << 64; // another lane
        assertEq(_validate(op, 0.05 ether), 1, "lane");

        op = _reset();
        op.callData = bytes.concat(op.callData, hex"00"); // anything but the exact reset
        assertEq(_validate(op, 0.05 ether), 1, "call data");

        op = _reset();
        assertEq(_validate(op, 0.3 ether), 1, "too expensive");

        op = _reset();
        op.sender = address(new QuantaPaymaster(ENTRY_POINT, bytes32(0))); // not a Quanta account
        op.callData = paymaster.resetCallData(op.sender);
        assertEq(_validate(op, 0.05 ether), 1, "not an account");
    }

    function test_OnePaidResetPerInterval() public {
        vm.warp(1_000_000);
        PackedUserOperation memory op = _reset();
        vm.prank(ENTRY_POINT);
        (bytes memory context,) = paymaster.validatePaymasterUserOp(op, bytes32(0), 0.05 ether);
        vm.prank(ENTRY_POINT);
        paymaster.postOp(0, context, 0, 0);
        op = _reset();
        assertEq(_validate(op, 0.05 ether), (uint256(1_000_000) + 30 days) << 208);
    }

    function test_OnlyEntryPoint() public {
        PackedUserOperation memory op = _reset();
        vm.expectRevert(QuantaPaymaster.NotEntryPoint.selector);
        paymaster.validatePaymasterUserOp(op, bytes32(0), 0);
        vm.expectRevert(QuantaPaymaster.NotEntryPoint.selector);
        paymaster.postOp(0, abi.encode(address(account)), 0, 0);
    }
}
