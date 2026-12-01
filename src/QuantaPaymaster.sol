// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PackedUserOperation, QuantaAccount} from "./QuantaAccount.sol";

/// @title QuantaPaymaster
/// @notice Pays for exactly one kind of operation: a Quanta account's recovery
///         key removing every device (resetDevices). A thief holding a device
///         can empty the account so a recovery can not pay its own fee; with
///         this paymaster it does not have to. The EntryPoint charges the
///         paymaster only the gas actually used, so nothing is left over in the
///         account to farm, and each account gets at most one paid reset every
///         RESET_INTERVAL. No owner and no withdrawal: fund it with small
///         amounts through EntryPoint.depositTo.
contract QuantaPaymaster {
    address public immutable entryPoint;
    /// Runtime code hash every genuine Quanta account has.
    bytes32 public immutable accountCodeHash;
    uint256 public constant RESET_INTERVAL = 30 days;
    /// Most one paid reset may cost, in wei, whatever gas fields it asks for.
    uint256 public constant MAX_COST = 0.2 ether;

    /// When each account last had a paid reset.
    mapping(address => uint256) public lastReset;

    error NotEntryPoint();

    constructor(address entryPoint_, bytes32 accountCodeHash_) {
        entryPoint = entryPoint_;
        accountCodeHash = accountCodeHash_;
    }

    /// @dev Approves only: a deployed Quanta account, signed by slot 0 (the
    ///      recovery key) in nonce lane 0, whose call data is exactly
    ///      executeUserOp([ {account, 0, resetDevices()} ]), costing at most
    ///      MAX_COST. A repeat within RESET_INTERVAL is returned as validAfter,
    ///      which the EntryPoint enforces.
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32, uint256 maxCost)
        external
        returns (bytes memory context, uint256 validationData)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        address account = userOp.sender;
        if (
            account.codehash != accountCodeHash || maxCost > MAX_COST || userOp.nonce >> 64 != 0
                || userOp.signature.length < 32 || uint256(bytes32(userOp.signature[0:32])) != 0
                || keccak256(userOp.callData) != keccak256(resetCallData(account))
        ) {
            return ("", 1);
        }
        uint256 last = lastReset[account];
        if (last != 0) validationData = (last + RESET_INTERVAL) << 208; // validAfter
        context = abi.encode(account);
    }

    /// @dev Records the reset whatever its outcome, so failing resets can not be repeated for free.
    function postOp(uint8, bytes calldata context, uint256, uint256) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        lastReset[abi.decode(context, (address))] = block.timestamp;
    }

    /// @notice The only call data this paymaster pays for.
    function resetCallData(address account) public pure returns (bytes memory) {
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(account, 0, abi.encodeCall(QuantaAccount.resetDevices, ()));
        return abi.encodePacked(QuantaAccount.executeUserOp.selector, abi.encode(calls));
    }
}
