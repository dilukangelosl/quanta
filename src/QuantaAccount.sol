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
///        It can be rotated but never removed, so the account is always
///        recoverable. Device slots hold keys from per device random secrets.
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
    }

    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint8 public constant MAX_HEIGHT = 20;
    uint256 public constant RECOVERY_SLOT = 0;
    uint256 public constant MAX_SLOTS = 16;

    address public immutable entryPoint;

    /// Signer slot to its current key. An empty root means the slot is free.
    mapping(uint256 => Key) public keys;
    /// Every public seed this account has ever used, in any slot. The SDK
    /// derives the seed from the same inputs as the one time keys, so a
    /// retired key set can never come back with its counter reset.
    mapping(bytes32 => bool) public usedSeeds;

    event KeySet(uint256 indexed slot, bytes32 root, bytes32 pkSeed, uint8 height);
    event KeyRemoved(uint256 indexed slot);

    error NotEntryPoint();
    error NotSelf();
    error InvalidKey();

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
        _setKey(RECOVERY_SLOT, root_, pkSeed_, height_);
    }

    receive() external payable {}

    /// @notice Called by the EntryPoint during the validation phase.
    /// @dev Signature layout: abi.encode(uint8 slot, uint32 leaf, bytes32[] ots, bytes32[] path)
    ///      with 67 ots entries and `height` path entries, canonically encoded.
    ///      Anything else, malformed or merely padded, returns SIG_VALIDATION_FAILED.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        validationData = _validateSignature(userOp.signature, userOpHash);
        if (missingAccountFunds != 0) {
            // The EntryPoint verifies the deposit itself; ignoring the result is the reference behaviour.
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    function execute(address target, uint256 value, bytes calldata data) external onlyEntryPoint {
        _call(target, value, data);
    }

    function executeBatch(Call[] calldata calls) external onlyEntryPoint {
        for (uint256 i; i < calls.length; ++i) {
            _call(calls[i].target, calls[i].value, calls[i].data);
        }
    }

    /// @notice Install a key in `slot`: add a device, rotate a device or rotate
    ///         the recovery key. Only through a user operation signed by a
    ///         current key. The new tree starts at leaf 0.
    function setKey(uint256 slot, bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight) external onlySelf {
        if (slot >= MAX_SLOTS) revert InvalidKey();
        _setKey(slot, newRoot, newPkSeed, newHeight);
    }

    /// @notice Remove a lost or retired device. The recovery slot can not be removed.
    function removeKey(uint256 slot) external onlySelf {
        if (slot == RECOVERY_SLOT || slot >= MAX_SLOTS || keys[slot].root == bytes32(0)) revert InvalidKey();
        delete keys[slot];
        emit KeyRemoved(slot);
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

    function _validateSignature(bytes calldata signature, bytes32 userOpHash) internal returns (uint256) {
        (bool ok, uint256 slot) = _canonicalHead(signature);
        if (!ok) return SIG_VALIDATION_FAILED;

        Key storage key = keys[slot];
        bytes32 root = key.root;
        (, uint32 leaf, bytes32[] memory ots, bytes32[] memory path) =
            abi.decode(signature, (uint8, uint32, bytes32[], bytes32[]));
        if (XMSS.computeRoot(key.pkSeed, root, leaf, userOpHash, ots, path) != root) return SIG_VALIDATION_FAILED;

        // Burn this leaf and every skipped one before anything else can run.
        key.nextLeaf = leaf + 1;
        return SIG_VALIDATION_SUCCESS;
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

    function _setKey(uint256 slot, bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight) internal {
        if (newRoot == bytes32(0) || newPkSeed == bytes32(0) || newHeight == 0 || newHeight > MAX_HEIGHT) {
            revert InvalidKey();
        }
        if (usedSeeds[newPkSeed]) revert InvalidKey();
        usedSeeds[newPkSeed] = true;
        keys[slot] = Key({root: newRoot, pkSeed: newPkSeed, nextLeaf: 0, height: newHeight});
        emit KeySet(slot, newRoot, newPkSeed, newHeight);
    }

    function _call(address target, uint256 value, bytes calldata data) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}
