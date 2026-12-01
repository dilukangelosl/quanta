// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title XMSS
/// @notice Verifier for a stateful hash based signature: Winternitz one time
///         signatures (w = 16) authenticated by a Merkle tree, in the spirit of
///         XMSS (RFC 8391) and NIST SP 800 208, instantiated with keccak256.
/// @dev Security rests only on the preimage and second preimage resistance of
///      keccak256. Every hash is tweaked with the public seed and its exact
///      position (leaf, chain, step or tree level and index) so that an attacker
///      cannot amortise work across targets.
///
///      Each leaf key MUST sign at most one message. The library cannot enforce
///      that; the caller has to track consumed leaves.
///
///      The off chain implementation lives in sdk/src/xmss.ts and both sides
///      are tied together by the vectors in test/vectors.
library XMSS {
    /// Number of base 16 digits of the 256 bit message digest.
    uint256 internal constant LEN1 = 64;
    /// Checksum digits. Max checksum is 64 * 15 = 960, which fits in 3 nibbles.
    uint256 internal constant LEN2 = 3;
    /// Total Winternitz chains per one time key.
    uint256 internal constant LEN = LEN1 + LEN2;
    /// Last position on a chain (w - 1).
    uint256 internal constant MAX_STEP = 15;

    uint8 internal constant DOMAIN_CHAIN = 0;
    uint8 internal constant DOMAIN_LEAF = 1;
    uint8 internal constant DOMAIN_NODE = 2;
    uint8 internal constant DOMAIN_MSG = 3;

    /// @notice Recomputes the Merkle root implied by a signature.
    /// @dev Callers must check `ots.length == LEN`, `path.length == height`
    ///      and `leaf < 2**height` beforehand; this function assumes it.
    ///      `root` is the root the caller expects: it is bound into the message
    ///      digest, so a signature made for one tree never verifies in another.
    function computeRoot(
        bytes32 pkSeed,
        bytes32 root,
        uint32 leaf,
        bytes32 message,
        bytes32[] memory ots,
        bytes32[] memory path
    ) internal pure returns (bytes32) {
        return _rootFromPath(pkSeed, leaf, _leafFromSignature(pkSeed, root, leaf, message, ots), path);
    }

    function messageDigest(bytes32 pkSeed, bytes32 root, uint32 leaf, bytes32 message)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(pkSeed, DOMAIN_MSG, leaf, root, message));
    }

    function _leafFromSignature(bytes32 pkSeed, bytes32 root, uint32 leaf, bytes32 message, bytes32[] memory ots)
        private
        pure
        returns (bytes32)
    {
        uint256 d = uint256(messageDigest(pkSeed, root, leaf, message));
        bytes32[LEN] memory pk;
        uint256 checksum;

        for (uint256 i; i < LEN1; ++i) {
            uint256 digit = (d >> (252 - 4 * i)) & 0xf;
            checksum += MAX_STEP - digit;
            pk[i] = _chain(pkSeed, leaf, i, ots[i], digit);
        }
        for (uint256 k; k < LEN2; ++k) {
            uint256 digit = (checksum >> (8 - 4 * k)) & 0xf;
            pk[LEN1 + k] = _chain(pkSeed, leaf, LEN1 + k, ots[LEN1 + k], digit);
        }

        return keccak256(abi.encodePacked(pkSeed, DOMAIN_LEAF, leaf, pk));
    }

    /// @dev Walks chain `index` from position `start` to the end of the chain.
    ///      Uses scratch memory directly: this loop runs up to ~1000 times per
    ///      signature, so avoiding abi.encodePacked allocations matters.
    ///      Layout hashed (71 bytes):
    ///      pkSeed (32) | DOMAIN_CHAIN (1) | leaf (4) | index (1) | step (1) | x (32)
    function _chain(bytes32 pkSeed, uint32 leaf, uint256 index, bytes32 x, uint256 start)
        private
        pure
        returns (bytes32 out)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, pkSeed)
            // Pack domain, leaf and index into bytes 32..37 of the buffer.
            mstore(add(buf, 32), shl(208, or(or(shl(40, DOMAIN_CHAIN), shl(8, leaf)), and(index, 0xff))))
            out := x
            for { let s := start } lt(s, MAX_STEP) { s := add(s, 1) } {
                mstore8(add(buf, 38), s)
                mstore(add(buf, 39), out)
                out := keccak256(buf, 71)
            }
        }
    }

    function _rootFromPath(bytes32 pkSeed, uint32 leaf, bytes32 node, bytes32[] memory path)
        private
        pure
        returns (bytes32)
    {
        uint256 idx = leaf;
        for (uint256 level; level < path.length; ++level) {
            uint32 parent = uint32(idx >> 1);
            uint8 height = uint8(level + 1);
            node = idx & 1 == 0
                ? keccak256(abi.encodePacked(pkSeed, DOMAIN_NODE, height, parent, node, path[level]))
                : keccak256(abi.encodePacked(pkSeed, DOMAIN_NODE, height, parent, path[level], node));
            idx >>= 1;
        }
        return node;
    }
}
