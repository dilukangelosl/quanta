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
/// @notice ERC 4337 smart account whose only authority is a hash based,
///         post quantum signature (see XMSS.sol).
/// @dev Design choices worth knowing before you review:
///      * No ECDSA fallback, no owner EOA, no guardian. Anything that can move
///        funds is quantum breakable, so it is not here.
///      * No proxy and no upgrade path. The code you audit is the code that
///        runs. Moving to a new implementation means moving funds.
///      * One time key reuse is the catastrophic failure mode of this scheme,
///        so the account refuses any leaf at or below the last one it accepted.
///        Leaves may be skipped (an operation that never landed burns its leaf).
///      * No ERC 1271. A view function cannot consume a leaf, so off chain
///        signatures would bypass the on chain reuse guard.
contract QuantaAccount {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint8 public constant MAX_HEIGHT = 20;

    address public immutable entryPoint;

    /// Merkle root of the current key tree.
    bytes32 public root;
    /// Public seed that tweaks every hash of the current key tree.
    bytes32 public pkSeed;
    /// Lowest leaf that may still sign. Everything below is burned.
    uint32 public nextLeaf;
    /// Height of the current key tree: it holds 2**height one time keys.
    uint8 public height;
    /// Every public seed this account has ever used. The SDK derives the seed
    /// from master, chain id, epoch and height, the same inputs as the one time
    /// keys, so a retired key set can never come back with nextLeaf reset,
    /// even under a different root or height.
    mapping(bytes32 => bool) public usedSeeds;

    event KeyRotated(bytes32 indexed root, bytes32 pkSeed, uint8 height);

    error NotEntryPoint();
    error NotSelf();
    error InvalidKey();

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        _;
    }

    constructor(address entryPoint_, bytes32 root_, bytes32 pkSeed_, uint8 height_) {
        entryPoint = entryPoint_;
        _setKey(root_, pkSeed_, height_);
    }

    receive() external payable {}

    /// @notice Called by the EntryPoint during the validation phase.
    /// @dev Signature layout: abi.encode(uint32 leaf, bytes32[] ots, bytes32[] path)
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

    /// @notice Replace the key tree. Must be called by the account itself,
    ///         i.e. through a user operation signed by the current key.
    /// @dev Rotate well before the tree runs out. The new tree starts at leaf 0.
    function rotateKey(bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight) external {
        if (msg.sender != address(this)) revert NotSelf();
        _setKey(newRoot, newPkSeed, newHeight);
    }

    /// @notice Number of signatures left before the key must be rotated.
    function remainingSignatures() external view returns (uint256) {
        return (uint256(1) << height) - nextLeaf;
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
        uint256 h = height;
        // Exactly one byte string is accepted per (leaf, ots, path): the canonical
        // encoding. Checking every head word up front also means abi.decode below
        // can not revert, and a bundler can not pad or re encode a pending op.
        uint256 otsAt = 0x60;
        uint256 pathAt = otsAt + 0x20 + XMSS.LEN * 0x20;
        if (signature.length != pathAt + 0x20 + h * 0x20) return SIG_VALIDATION_FAILED;
        uint256 leafWord = uint256(bytes32(signature[0:32]));
        if (
            uint256(bytes32(signature[32:64])) != otsAt || uint256(bytes32(signature[64:96])) != pathAt
                || uint256(bytes32(signature[otsAt:otsAt + 32])) != XMSS.LEN
                || uint256(bytes32(signature[pathAt:pathAt + 32])) != h || leafWord < nextLeaf || leafWord >> h != 0
        ) {
            return SIG_VALIDATION_FAILED;
        }

        (uint32 leaf, bytes32[] memory ots, bytes32[] memory path) =
            abi.decode(signature, (uint32, bytes32[], bytes32[]));
        bytes32 r = root;
        if (XMSS.computeRoot(pkSeed, r, leaf, userOpHash, ots, path) != r) return SIG_VALIDATION_FAILED;

        // Burn this leaf and every skipped one before anything else can run.
        nextLeaf = leaf + 1;
        return SIG_VALIDATION_SUCCESS;
    }

    function _setKey(bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight) internal {
        if (newRoot == bytes32(0) || newPkSeed == bytes32(0) || newHeight == 0 || newHeight > MAX_HEIGHT) {
            revert InvalidKey();
        }
        if (usedSeeds[newPkSeed]) revert InvalidKey();
        usedSeeds[newPkSeed] = true;
        root = newRoot;
        pkSeed = newPkSeed;
        height = newHeight;
        nextLeaf = 0;
        emit KeyRotated(newRoot, newPkSeed, newHeight);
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
