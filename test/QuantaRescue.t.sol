// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "../src/QuantaAccount.sol";
import {QuantaRescue, IEntryPoint} from "../src/QuantaRescue.sol";

/// Records what the rescue contract asks of the EntryPoint, in order.
contract MockEntryPoint {
    address public depositedFor;
    uint256 public deposited;
    bool public handledAfterDeposit;

    function depositTo(address account) external payable {
        depositedFor = account;
        deposited += msg.value;
    }

    function handleOps(PackedUserOperation[] calldata, address payable) external {
        handledAfterDeposit = deposited != 0;
    }
}

contract QuantaRescueTest is Test {
    MockEntryPoint ep = new MockEntryPoint();
    QuantaRescue rescue = new QuantaRescue(IEntryPoint(address(ep)));
    address constant PAYMASTER = address(0xBEEF);

    function _ops(uint256 n) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](n);
    }

    function test_TopsUpThePayeeBeforeHandling() public {
        rescue.depositAndHandle{value: 1 ether}(PAYMASTER, _ops(1), payable(address(this)));
        assertEq(ep.depositedFor(), PAYMASTER);
        assertEq(ep.deposited(), 1 ether);
        assertTrue(ep.handledAfterDeposit());
    }

    function test_NoValueSkipsTheDeposit() public {
        rescue.depositAndHandle(PAYMASTER, _ops(1), payable(address(this)));
        assertEq(ep.depositedFor(), address(0));
    }

    function test_ExactlyOneOperation() public {
        vm.expectRevert(QuantaRescue.OneOperation.selector);
        rescue.depositAndHandle(PAYMASTER, _ops(2), payable(address(this)));
    }
}
