// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PackedUserOperation} from "./QuantaAccount.sol";

interface IEntryPoint {
    function depositTo(address account) external payable;
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// @title QuantaRescue
/// @notice Funds an account's EntryPoint deposit and runs its operation in the
///         same transaction. A thief holding a device can drain an account's
///         balance every block to stop a recovery operation from paying its
///         prefund; done atomically, there is no gap to drain. No owner, no
///         state: if handleOps fails, everything reverts and the value returns.
contract QuantaRescue {
    IEntryPoint public immutable entryPoint;

    error OneOperation();

    constructor(IEntryPoint entryPoint_) {
        entryPoint = entryPoint_;
    }

    function depositAndHandle(PackedUserOperation[] calldata ops, address payable beneficiary) external payable {
        if (ops.length != 1) revert OneOperation();
        entryPoint.depositTo{value: msg.value}(ops[0].sender);
        entryPoint.handleOps(ops, beneficiary);
    }
}
