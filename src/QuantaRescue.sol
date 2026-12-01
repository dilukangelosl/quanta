// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PackedUserOperation} from "./QuantaAccount.sol";

interface IEntryPoint {
    function depositTo(address account) external payable;
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
}

/// @title QuantaRescue
/// @notice Tops up an EntryPoint deposit and runs one operation in the same
///         transaction. The relayer uses it for paid recovery resets: it
///         deposits whatever QuantaPaymaster is short of the reset's prefund,
///         so nobody can drain the paymaster beforehand to block a recovery,
///         and what is left over stays in the paymaster, which nobody can
///         withdraw from. No owner, no state: if handleOps fails, everything
///         reverts and the value returns.
contract QuantaRescue {
    IEntryPoint public immutable entryPoint;

    error OneOperation();

    constructor(IEntryPoint entryPoint_) {
        entryPoint = entryPoint_;
    }

    function depositAndHandle(address payee, PackedUserOperation[] calldata ops, address payable beneficiary)
        external
        payable
    {
        if (ops.length != 1) revert OneOperation();
        if (msg.value != 0) entryPoint.depositTo{value: msg.value}(payee);
        entryPoint.handleOps(ops, beneficiary);
    }
}
