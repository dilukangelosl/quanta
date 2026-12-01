// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PackedUserOperation, QuantaAccount} from "./QuantaAccount.sol";

/// @title QuantaPaymaster
/// @notice Pays for exactly one kind of operation: a Quanta account's recovery
///         key removing every device (resetDevices). A thief holding a device
///         can empty the account so a recovery can not pay its own fee; with
///         this paymaster it does not have to.
/// @dev What it pays is bounded by the operation's own fields, so every one
///      of them is capped here, and the priority fee must be zero: the
///      EntryPoint then charges (gas used + preVerificationGas) at the base
///      fee, leaving a bundler at most a few cents of preVerificationGas slack.
///      Each account with at least one device gets one paid reset every
///      RESET_INTERVAL; the in flight flag stops several from one bundle, and
///      postOp always has enough gas to record it. It only pays inside
///      transactions the Quanta relayer sends, which budgets it. No owner, no withdrawal:
///      fund it with small amounts through EntryPoint.depositTo. Bundlers that
///      follow ERC 7562 will not carry its operations (it is unstaked and uses
///      postOp); it is meant for the Quanta relayer or self bundling.
contract QuantaPaymaster {
    address public immutable entryPoint;
    /// Runtime code hash every genuine Quanta account has.
    bytes32 public immutable accountCodeHash;
    /// The only sender whose bundles it pays for: the Quanta relayer, which
    /// budgets sponsorship. Anyone else bundling resets could otherwise spend
    /// the deposit outside that budget.
    address public immutable relayer;
    uint256 public constant RESET_INTERVAL = 30 days;

    uint256 public constant MAX_VERIFICATION_GAS = 450_000;
    uint256 public constant MAX_CALL_GAS = 600_000;
    /// Enough for resetDevices to remove all 15 devices from cold storage, so
    /// every paid reset really removes them and can not be farmed empty.
    uint256 public constant MIN_CALL_GAS = 300_000;
    uint256 public constant MAX_PRE_VERIFICATION_GAS = 160_000;
    uint256 public constant MAX_PAYMASTER_VERIFICATION_GAS = 250_000;
    uint256 public constant MIN_POST_OP_GAS = 50_000;
    uint256 public constant MAX_POST_OP_GAS = 100_000;
    uint256 public constant MAX_FEE_PER_GAS = 250 gwei;

    /// When each account last had a paid reset.
    mapping(address => uint256) public lastReset;

    error NotEntryPoint();

    constructor(address entryPoint_, bytes32 accountCodeHash_, address relayer_) {
        entryPoint = entryPoint_;
        accountCodeHash = accountCodeHash_;
        relayer = relayer_;
    }

    /// @dev Approves only: a deployed Quanta account with at least one device,
    ///      signed by slot 0 (the recovery key) in nonce lane 0, whose call
    ///      data is exactly executeUserOp([ {account, 0, resetDevices()} ]),
    ///      with every gas field within the caps and a zero priority fee. A
    ///      repeat within RESET_INTERVAL is returned as validAfter.
    function validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32, uint256)
        external
        returns (bytes memory context, uint256 validationData)
    {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        address account = userOp.sender;
        // Set from validation until the end of the transaction, so one bundle
        // can not hold two resets for an account. Transient: it can never get
        // stuck, even if postOp is skipped.
        bytes32 flag = keccak256(abi.encode("quanta.paymaster.inflight", account));
        uint256 busy;
        assembly ("memory-safe") {
            busy := tload(flag)
        }
        if (
            tx.origin != relayer || userOp.initCode.length != 0 || account.codehash != accountCodeHash || busy != 0
                || userOp.nonce >> 64 != 0 || userOp.signature.length < 32
                || uint256(bytes32(userOp.signature[0:32])) != 0 || !_withinCaps(userOp)
                || keccak256(userOp.callData) != keccak256(resetCallData(account))
                || !_hasDevice(QuantaAccount(payable(account)))
        ) {
            return ("", 1);
        }
        assembly ("memory-safe") {
            tstore(flag, 1)
        }
        uint256 last = lastReset[account];
        if (last != 0) validationData = (last + RESET_INTERVAL) << 208; // validAfter
        context = abi.encode(account);
    }

    /// @dev Always has at least MIN_POST_OP_GAS, so the reset is recorded
    ///      whatever the operation's outcome.
    function postOp(uint8, bytes calldata context, uint256, uint256) external {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        address account = abi.decode(context, (address));
        lastReset[account] = block.timestamp;
    }

    /// @notice The only call data this paymaster pays for.
    function resetCallData(address account) public pure returns (bytes memory) {
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(account, 0, abi.encodeCall(QuantaAccount.resetDevices, ()));
        return abi.encodePacked(QuantaAccount.executeUserOp.selector, abi.encode(calls));
    }

    function _withinCaps(PackedUserOperation calldata op) private pure returns (bool) {
        if (op.paymasterAndData.length != 52) return false; // address, two gas limits, no data
        uint256 verificationGas = uint128(bytes16(op.accountGasLimits));
        uint256 callGas = uint128(uint256(op.accountGasLimits));
        uint256 priorityFee = uint128(bytes16(op.gasFees));
        uint256 maxFee = uint128(uint256(op.gasFees));
        uint256 pmVerificationGas = uint128(bytes16(op.paymasterAndData[20:36]));
        uint256 postOpGas = uint128(bytes16(op.paymasterAndData[36:52]));
        return verificationGas <= MAX_VERIFICATION_GAS && callGas >= MIN_CALL_GAS && callGas <= MAX_CALL_GAS
            && op.preVerificationGas <= MAX_PRE_VERIFICATION_GAS && priorityFee == 0 && maxFee <= MAX_FEE_PER_GAS
            && pmVerificationGas <= MAX_PAYMASTER_VERIFICATION_GAS && postOpGas >= MIN_POST_OP_GAS
            && postOpGas <= MAX_POST_OP_GAS;
    }

    /// @dev Fresh accounts with nothing to remove can not farm the paymaster.
    ///      remainingSignatures reads one storage word for an empty slot, so
    ///      scanning all 15 stays cheap even when only the last one is used.
    function _hasDevice(QuantaAccount account) private view returns (bool) {
        for (uint256 slot = 1; slot < 16; ++slot) {
            if (account.remainingSignatures(slot) != 0) return true;
        }
        return false;
    }
}
