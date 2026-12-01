// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {XMSS} from "./XMSS.sol";

/// @dev ERC 4337 v0.7 / v0.8 user operation, as passed by the EntryPoint.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @title QuantaAccount
/// @notice ERC 4337 smart account whose only authority is a set of hash based,
///         post quantum keys (see XMSS.sol), one per device.
/// @dev Design choices worth knowing before you review:
///      * No ECDSA fallback, no owner EOA, no guardian. Anything that can move
///        funds is quantum breakable, so it is not here.
///      * No proxy and no upgrade path. The code you audit is the code that
///        runs. Moving to a new implementation means moving funds.
///      * One time key reuse is the catastrophic failure mode of this scheme.
///        Every signer (slot) has its own key tree and its own leaf counter, so
///        two devices never draw from the same pool of one time keys. Within a
///        slot the account refuses any leaf at or below the last one accepted.
///      * Slot 0 is the recovery key, derived from the owner's backup phrase.
///        Only the recovery key itself can rotate it, and it can never be
///        removed, so a stolen device can not lock the owner out of recovery.
///        Device slots hold keys from per device random secrets.
///      * Every operation executes through executeUserOp, so the account knows
///        which slot signed it while it runs. Key management checks that
///        signer: devices may add devices, remove devices and rotate their own
///        key; only the recovery key may rotate itself or reset all devices.
///        A device added by another device can not sign for DEVICE_DELAY.
///      * No ERC 1271. A view function cannot consume a leaf, so off chain
///        signatures would bypass the on chain reuse guard.
contract QuantaAccount {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct Key {
        /// Merkle root of the key tree.
        bytes32 root;
        /// Public seed that tweaks every hash of the key tree.
        bytes32 pkSeed;
        /// Lowest leaf that may still sign. Everything below is burned.
        uint32 nextLeaf;
        /// The tree holds 2**height one time keys.
        uint8 height;
        /// The key can not sign before this time. Devices added by another
        /// device wait DEVICE_DELAY, so a phished or stolen approval can be
        /// removed before it acts. Zero for the recovery key and for keys the
        /// recovery key or the device itself installs.
        uint40 activeAfter;
    }

    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint8 public constant MAX_HEIGHT = 20;
    uint256 public constant RECOVERY_SLOT = 0;
    uint256 public constant MAX_SLOTS = 16;
    uint256 public constant DEVICE_DELAY = 24 hours;

    address public immutable entryPoint;

    /// Signer slot to its current key. An empty root means the slot is free.
    mapping(uint256 => Key) public keys;
    /// Every public seed this account has ever used, in any slot. The SDK
    /// derives the seed from the same inputs as the one time keys, so a
    /// retired key set can never come back with its counter reset.
    mapping(bytes32 => bool) public usedSeeds;

    event KeySet(uint256 indexed slot, bytes32 root, bytes32 pkSeed, uint8 height, uint40 activeAfter);
    event KeyRemoved(uint256 indexed slot);

    error NotEntryPoint();
    error NotSelf();
    error InvalidKey();
    error SlotTaken();
    error NotRecovery();
    error RevokedSigner();
    error ForbiddenCall();

    /// EntryPoint functions an account may call: depositTo(address), withdrawTo(address,uint256).
    bytes4 private constant DEPOSIT_TO = 0xb760faf9;
    bytes4 private constant WITHDRAW_TO = 0x205c2878;

    /// Transient storage slot holding (signer slot + 1) while an operation executes.
    uint256 private constant SIGNER = uint256(keccak256("quanta.account.signer")) - 1;

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        _;
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf();
        _;
    }

    /// @param root_ etc. are the recovery key (slot 0). Devices are added by
    ///        signed user operations, so nobody can front run deployment with a
    ///        key of their own: the address commits to the recovery key alone.
    constructor(address entryPoint_, bytes32 root_, bytes32 pkSeed_, uint8 height_) {
        entryPoint = entryPoint_;
        _setKey(RECOVERY_SLOT, root_, pkSeed_, height_, 0);
    }

    receive() external payable {}

    /// @notice Called by the EntryPoint during the validation phase.
    /// @dev Signature layout: abi.encode(uint8 slot, uint32 leaf, bytes32[] ots, bytes32[] path)
    ///      with 67 ots entries and `height` path entries, canonically encoded,
    ///      and the nonce key (the nonce's upper 192 bits) must equal the slot.
    ///      Anything else, malformed or merely padded, returns SIG_VALIDATION_FAILED.
    ///      A key that is not active yet returns its activeAfter as validAfter.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        // Only operations that execute through executeUserOp are valid. Any
        // other callData would be called on this account directly by the
        // EntryPoint, skipping the revocation and signer checks there (and could
        // even replay validateUserOp to burn another key's leaves).
        if (userOp.callData.length < 4 || bytes4(userOp.callData[0:4]) != this.executeUserOp.selector) {
            validationData = SIG_VALIDATION_FAILED;
        } else {
            validationData = _validateSignature(userOp.signature, userOpHash, userOp.nonce);
        }
        if (missingAccountFunds != 0) {
            // The EntryPoint verifies the deposit itself; ignoring the result is the reference behaviour.
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    /// @notice ERC 4337 v0.7 execution entry. callData is this selector
    ///         followed by abi.encode(Call[]). The EntryPoint passes the whole
    ///         user operation, so the signing slot is known while it runs.
    /// @dev handleOps only gets here after validation succeeded. The EntryPoint's
    ///      delegateAndRevert can also call this unvalidated, but always reverts,
    ///      so nothing it does persists.
    function executeUserOp(PackedUserOperation calldata userOp, bytes32) external onlyEntryPoint {
        uint256 slot = uint256(bytes32(userOp.signature[0:32]));
        uint256 leaf = uint256(bytes32(userOp.signature[32:64]));
        // The key that validated this op must still be the slot's key. Validation
        // left nextLeaf above the signed leaf; removing, re adding or rotating a
        // key earlier in the same bundle resets it to 0, so a revoked key fails
        // here even if its slot was refilled.
        if (slot >= MAX_SLOTS || leaf >= keys[slot].nextLeaf) revert RevokedSigner();
        Call[] memory calls = abi.decode(userOp.callData[4:], (Call[]));
        uint256 signer = SIGNER;
        assembly ("memory-safe") {
            tstore(signer, add(slot, 1))
        }
        for (uint256 i; i < calls.length; ++i) {
            // The EntryPoint is only reachable for deposits and withdrawals, so
            // no key can bump another lane's nonce (incrementNonce) to cancel
            // the recovery key's pending operations.
            if (calls[i].target == entryPoint) {
                bytes memory d = calls[i].data;
                bytes4 sel;
                assembly ("memory-safe") {
                    sel := mload(add(d, 32))
                }
                if (d.length < 4 || (sel != DEPOSIT_TO && sel != WITHDRAW_TO)) revert ForbiddenCall();
            }
            _call(calls[i].target, calls[i].value, calls[i].data);
        }
        assembly ("memory-safe") {
            tstore(signer, 0)
        }
    }

    /// @notice Register a new device in an empty slot. Any current key may do this.
    function addKey(uint256 slot, bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight) external onlySelf {
        _signer();
        if (slot == RECOVERY_SLOT || slot >= MAX_SLOTS) revert InvalidKey();
        if (keys[slot].root != bytes32(0)) revert SlotTaken();
        uint40 activeAfter = _signer() == RECOVERY_SLOT ? 0 : uint40(block.timestamp + DEVICE_DELAY);
        _setKey(slot, newRoot, newPkSeed, newHeight, activeAfter);
    }

    /// @notice Replace the signer's own key with a fresh tree. The recovery key
    ///         rotates slot 0 this way; nothing else can touch slot 0.
    function rotateKey(bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight) external onlySelf {
        _setKey(_signer(), newRoot, newPkSeed, newHeight, 0);
    }

    /// @notice Remove a lost or retired device. The recovery slot can not be removed.
    function removeKey(uint256 slot) external onlySelf {
        _signer();
        if (slot == RECOVERY_SLOT || slot >= MAX_SLOTS || keys[slot].root == bytes32(0)) revert InvalidKey();
        delete keys[slot];
        emit KeyRemoved(slot);
    }

    /// @notice Remove every device. Recovery key only, used when restoring
    ///         after devices were lost or stolen.
    function resetDevices() external onlySelf {
        if (_signer() != RECOVERY_SLOT) revert NotRecovery();
        for (uint256 slot = 1; slot < MAX_SLOTS; ++slot) {
            if (keys[slot].root != bytes32(0)) {
                delete keys[slot];
                emit KeyRemoved(slot);
            }
        }
    }

    /// @notice Number of signatures `slot` has left before it must rotate.
    function remainingSignatures(uint256 slot) external view returns (uint256) {
        Key storage k = keys[slot];
        if (k.root == bytes32(0)) return 0;
        return (uint256(1) << k.height) - k.nextLeaf;
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 // ERC165
            || id == 0x150b7a02 // ERC721Receiver
            || id == 0x4e2312e0; // ERC1155Receiver
    }

    function _validateSignature(bytes calldata signature, bytes32 userOpHash, uint256 nonce)
        internal
        returns (uint256)
    {
        (bool ok, uint256 slot) = _canonicalHead(signature);
        // Each slot signs in its own nonce lane, so one key can not open many
        // parallel lanes and different keys never share one.
        if (!ok || nonce >> 64 != slot) return SIG_VALIDATION_FAILED;

        Key storage key = keys[slot];
        bytes32 root = key.root;
        (, uint32 leaf, bytes32[] memory ots, bytes32[] memory path) =
            abi.decode(signature, (uint8, uint32, bytes32[], bytes32[]));
        if (XMSS.computeRoot(key.pkSeed, root, leaf, userOpHash, ots, path) != root) return SIG_VALIDATION_FAILED;

        // Burn this leaf and every skipped one before anything else can run.
        key.nextLeaf = leaf + 1;
        // validAfter in bits 208..255; the EntryPoint rejects the op until then.
        return uint256(key.activeAfter) << 208;
    }

    /// @dev Exactly one byte string is accepted per (slot, leaf, ots, path): the
    ///      canonical encoding for a live slot, with a leaf the slot can still
    ///      use. Checking every head word up front also means abi.decode can
    ///      not revert, and a bundler can not pad or re encode a pending op.
    function _canonicalHead(bytes calldata signature) internal view returns (bool, uint256) {
        if (signature.length < 0x80) return (false, 0);
        uint256 slot = uint256(bytes32(signature[0:32]));
        if (slot >= MAX_SLOTS) return (false, 0);
        Key storage key = keys[slot];
        if (key.root == bytes32(0)) return (false, 0);

        uint256 h = key.height;
        uint256 otsAt = 0x80;
        uint256 pathAt = otsAt + 0x20 + XMSS.LEN * 0x20;
        if (signature.length != pathAt + 0x20 + h * 0x20) return (false, 0);
        uint256 leafWord = uint256(bytes32(signature[32:64]));
        bool ok = uint256(bytes32(signature[64:96])) == otsAt && uint256(bytes32(signature[96:128])) == pathAt
            && uint256(bytes32(signature[otsAt:otsAt + 32])) == XMSS.LEN
            && uint256(bytes32(signature[pathAt:pathAt + 32])) == h && leafWord >= key.nextLeaf && leafWord >> h == 0;
        return (ok, slot);
    }

    /// @dev The slot that signed the operation now executing. Reverts outside one.
    function _signer() internal view returns (uint256) {
        uint256 signer = SIGNER;
        uint256 v;
        assembly ("memory-safe") {
            v := tload(signer)
        }
        if (v == 0) revert NotSelf();
        return v - 1;
    }

    function _setKey(uint256 slot, bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight, uint40 activeAfter) internal {
        if (newRoot == bytes32(0) || newPkSeed == bytes32(0) || newHeight == 0 || newHeight > MAX_HEIGHT) {
            revert InvalidKey();
        }
        if (usedSeeds[newPkSeed]) revert InvalidKey();
        usedSeeds[newPkSeed] = true;
        keys[slot] = Key({root: newRoot, pkSeed: newPkSeed, nextLeaf: 0, height: newHeight, activeAfter: activeAfter});
        emit KeySet(slot, newRoot, newPkSeed, newHeight, activeAfter);
    }

    function _call(address target, uint256 value, bytes memory data) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}
