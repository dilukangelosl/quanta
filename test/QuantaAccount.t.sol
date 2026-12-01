// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {QuantaAccount, PackedUserOperation} from "../src/QuantaAccount.sol";
import {QuantaFactory} from "../src/QuantaFactory.sol";

contract Target {
    uint256 public value;

    function set(uint256 v) external payable {
        value = v;
    }

    function boom() external pure {
        revert("boom");
    }
}

/// Signatures in test/vectors/xmss.json are produced by the TypeScript SDK
/// (`npm run vectors` in sdk/), so every passing case here is a cross
/// implementation check.
contract QuantaAccountTest is Test {
    address constant ENTRY_POINT = address(0x4337);

    QuantaAccount account;
    string json;
    bytes32 root;
    bytes32 pkSeed;
    uint8 height;

    function setUp() public {
        json = vm.readFile("test/vectors/xmss.json");
        root = vm.parseJsonBytes32(json, ".root");
        pkSeed = vm.parseJsonBytes32(json, ".pkSeed");
        height = uint8(vm.parseJsonUint(json, ".height"));
        account = new QuantaAccount(ENTRY_POINT, root, pkSeed, height);
        vm.deal(address(account), 10 ether);
    }

    function _case(uint256 i) internal view returns (uint32 leaf, bytes32 message, bytes memory signature) {
        string memory p = string.concat(".cases[", vm.toString(i), "]");
        leaf = uint32(vm.parseJsonUint(json, string.concat(p, ".leaf")));
        message = vm.parseJsonBytes32(json, string.concat(p, ".message"));
        signature = vm.parseJsonBytes(json, string.concat(p, ".signature"));
    }

    function _validate(bytes memory signature, bytes32 hash) internal returns (uint256) {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = signature;
        vm.prank(ENTRY_POINT);
        return account.validateUserOp(op, hash, 0);
    }

    function test_AcceptsSdkSignaturesInOrder() public {
        for (uint256 i; i < 4; ++i) {
            (uint32 leaf, bytes32 message, bytes memory sig) = _case(i);
            assertEq(_validate(sig, message), 0, "valid signature rejected");
            assertEq(account.nextLeaf(), leaf + 1);
        }
        assertEq(account.remainingSignatures(), 0);
    }

    function test_RejectsLeafReuse() public {
        (, bytes32 message, bytes memory sig) = _case(1);
        assertEq(_validate(sig, message), 0);
        assertEq(_validate(sig, message), 1, "leaf reused");
    }

    function test_RejectsLowerLeafAfterSkip() public {
        (, bytes32 m6, bytes memory s6) = _case(2);
        (, bytes32 m1, bytes memory s1) = _case(1);
        assertEq(_validate(s6, m6), 0);
        assertEq(_validate(s1, m1), 1, "burned leaf accepted");
    }

    function test_RejectsWrongMessage() public {
        (,, bytes memory sig) = _case(0);
        assertEq(_validate(sig, keccak256("other op")), 1);
        assertEq(account.nextLeaf(), 0, "failed validation consumed a leaf");
    }

    /// Any single bit flip anywhere, head words included, fails cleanly.
    function testFuzz_RejectsAnyBitFlip(uint256 bit) public {
        (, bytes32 message, bytes memory sig) = _case(0);
        bit = bound(bit, 0, sig.length * 8 - 1);
        sig[bit / 8] = sig[bit / 8] ^ bytes1(uint8(1) << uint8(bit % 8));
        assertEq(_validate(sig, message), 1);
        assertEq(account.nextLeaf(), 0);
    }

    function test_RejectsNonCanonicalEncodings() public {
        (, bytes32 message, bytes memory sig) = _case(0);
        assertEq(_validate(bytes.concat(sig, bytes32(0)), message), 1, "trailing bytes");
        assertEq(_validate("", message), 1, "empty");
        assertEq(_validate(new bytes(31), message), 1, "short");
        bytes memory dirty = bytes.concat(sig);
        dirty[0] = 0x01; // leaf word with high bits set
        assertEq(_validate(dirty, message), 1, "dirty leaf");
        assertEq(_validate(sig, message), 0, "canonical form still valid");
    }

    function test_SignatureIsBoundToItsRoot() public {
        (, bytes32 message, bytes memory sig) = _case(0);
        // Same seed and leaf keys, but the account expects another root.
        QuantaAccount other = new QuantaAccount(ENTRY_POINT, keccak256("other root"), pkSeed, height);
        PackedUserOperation memory op;
        op.signature = sig;
        vm.prank(ENTRY_POINT);
        assertEq(other.validateUserOp(op, message, 0), 1);
    }

    function test_RejectsWrongLeafField() public {
        (, bytes32 message, bytes memory sig) = _case(1);
        sig[31] = 0x02;
        assertEq(_validate(sig, message), 1);
    }

    function test_OnlyEntryPointCanValidateAndExecute() public {
        PackedUserOperation memory op;
        vm.expectRevert(QuantaAccount.NotEntryPoint.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(QuantaAccount.NotEntryPoint.selector);
        account.execute(address(this), 1, "");
    }

    function test_PaysPrefund() public {
        (, bytes32 message, bytes memory sig) = _case(0);
        PackedUserOperation memory op;
        op.signature = sig;
        vm.prank(ENTRY_POINT);
        account.validateUserOp(op, message, 1 ether);
        assertEq(ENTRY_POINT.balance, 1 ether);
    }

    function test_ExecuteAndBatch() public {
        Target t = new Target();
        vm.prank(ENTRY_POINT);
        account.execute(address(t), 1 ether, abi.encodeCall(Target.set, (42)));
        assertEq(t.value(), 42);
        assertEq(address(t).balance, 1 ether);

        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](2);
        calls[0] = QuantaAccount.Call(address(t), 0, abi.encodeCall(Target.set, (1)));
        calls[1] = QuantaAccount.Call(address(t), 0, abi.encodeCall(Target.boom, ()));
        vm.prank(ENTRY_POINT);
        vm.expectRevert(bytes("boom"));
        account.executeBatch(calls);
    }

    function test_RotateOnlyBySelfAndNeverBackToOldSeed() public {
        vm.expectRevert(QuantaAccount.NotSelf.selector);
        account.rotateKey(bytes32(uint256(1)), bytes32(uint256(2)), 10);

        vm.prank(ENTRY_POINT);
        account.execute(
            address(account), 0, abi.encodeCall(QuantaAccount.rotateKey, (bytes32(uint256(1)), bytes32(uint256(2)), 10))
        );
        assertEq(account.root(), bytes32(uint256(1)));
        assertEq(account.nextLeaf(), 0);

        // The old seed is refused even under a new root and height.
        vm.prank(ENTRY_POINT);
        vm.expectRevert(QuantaAccount.InvalidKey.selector);
        account.execute(
            address(account), 0, abi.encodeCall(QuantaAccount.rotateKey, (keccak256("new root"), pkSeed, height + 1))
        );
    }

    function test_RejectsBadKeys() public {
        vm.expectRevert(QuantaAccount.InvalidKey.selector);
        new QuantaAccount(ENTRY_POINT, bytes32(0), pkSeed, 4);
        vm.expectRevert(QuantaAccount.InvalidKey.selector);
        new QuantaAccount(ENTRY_POINT, root, pkSeed, 21);
    }

    function test_FactoryIsDeterministicAndIdempotent() public {
        QuantaFactory f = new QuantaFactory(ENTRY_POINT);
        address predicted = f.getAddress(root, pkSeed, height);
        assertEq(address(f.createAccount(root, pkSeed, height)), predicted);
        assertEq(address(f.createAccount(root, pkSeed, height)), predicted);
        assertTrue(f.getAddress(keccak256("other"), pkSeed, height) != predicted, "key not bound to address");
    }

    function test_GasValidateUserOp() public {
        (, bytes32 message, bytes memory sig) = _case(0);
        uint256 g = gasleft();
        _validate(sig, message);
        emit log_named_uint("validateUserOp gas (height 4)", g - gasleft());
    }
}
