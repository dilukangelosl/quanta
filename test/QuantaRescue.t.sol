// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PackedUserOperation} from "../src/QuantaAccount.sol";
import {QuantaRescue, IEntryPoint} from "../src/QuantaRescue.sol";

/// Records what the rescue contract asks of the EntryPoint, in order.
contract MockEntryPoint {
    mapping(address => uint256) public balanceOf;
    bool public handledAfterDeposit;
    address public watched;

    function depositTo(address account) external payable {
        balanceOf[account] += msg.value;
    }

    function handleOps(PackedUserOperation[] calldata, address payable) external {
        handledAfterDeposit = balanceOf[watched] != 0;
    }

    function watch(address a) external {
        watched = a;
    }
}

contract QuantaRescueTest is Test {
    MockEntryPoint ep = new MockEntryPoint();
    QuantaRescue rescue = new QuantaRescue(IEntryPoint(address(ep)));
    address constant PAYMASTER = address(0xBEEF);

    receive() external payable {}

    function _ops(uint256 n) internal pure returns (PackedUserOperation[] memory ops) {
        ops = new PackedUserOperation[](n);
    }

    function test_TopsUpOnlyTheShortfallAndReturnsTheRest() public {
        ep.watch(PAYMASTER);
        vm.deal(address(this), 1 ether);
        ep.depositTo{value: 0.3 ether}(PAYMASTER);
        uint256 before = address(this).balance;
        rescue.depositAndHandle{value: 0.5 ether}(PAYMASTER, 0.4 ether, _ops(1), payable(address(this)));
        assertEq(ep.balanceOf(PAYMASTER), 0.4 ether);
        assertTrue(ep.handledAfterDeposit());
        assertEq(before - address(this).balance, 0.1 ether, "only the shortfall is spent");
    }

    function test_NothingAddedWhenTheDepositSuffices() public {
        vm.deal(address(this), 1 ether);
        ep.depositTo{value: 0.5 ether}(PAYMASTER);
        uint256 before = address(this).balance;
        rescue.depositAndHandle{value: 0.4 ether}(PAYMASTER, 0.4 ether, _ops(1), payable(address(this)));
        assertEq(ep.balanceOf(PAYMASTER), 0.5 ether);
        assertEq(address(this).balance, before);
    }

    function test_ExactlyOneOperation() public {
        vm.expectRevert(QuantaRescue.OneOperation.selector);
        rescue.depositAndHandle(PAYMASTER, 0, _ops(2), payable(address(this)));
    }
}
