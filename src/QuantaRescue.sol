// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PackedUserOperation} from "./QuantaAccount.sol";

interface IEntryPoint {
    function depositTo(address account) external payable;
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function balanceOf(address account) external view returns (uint256);
}

/// @title QuantaRescue
/// @notice Brings an EntryPoint deposit up to what one operation needs and
///         runs it, in the same transaction. The relayer uses it for paid
///         recovery resets: the shortfall is worked out here, on chain, so
///         nothing about the deposit has to be pinned beforehand and nobody
///         can block a recovery by draining or nudging it. Whatever value is
///         not needed goes back to the caller; what is deposited and not used
///         stays in the payee's deposit. No owner, no state: if handleOps
///         fails, everything reverts and the value returns.
contract QuantaRescue {
    IEntryPoint public immutable entryPoint;

    error OneOperation();
    error RefundFailed();

    constructor(IEntryPoint entryPoint_) {
        entryPoint = entryPoint_;
    }

    /// @param required the deposit the operation needs (its prefund).
    function depositAndHandle(
        address payee,
        uint256 required,
        PackedUserOperation[] calldata ops,
        address payable beneficiary
    ) external payable {
        if (ops.length != 1) revert OneOperation();
        uint256 have = entryPoint.balanceOf(payee);
        uint256 add = required > have ? required - have : 0;
        if (add > msg.value) add = msg.value;
        if (add != 0) entryPoint.depositTo{value: add}(payee);
        entryPoint.handleOps(ops, beneficiary);
        if (msg.value > add) {
            (bool ok,) = msg.sender.call{value: msg.value - add}("");
            if (!ok) revert RefundFailed();
        }
    }
}
