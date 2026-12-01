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
/// implementation check. `.recovery` signs from slot 0, `.device` from slot 1.
contract QuantaAccountTest is Test {
    address constant ENTRY_POINT = address(0x4337);

    QuantaAccount account;
    string json;

    struct Vec {
        bytes32 root;
        bytes32 pkSeed;
        uint8 height;
    }

    Vec rec;
    Vec dev;

    function setUp() public {
        json = vm.readFile("test/vectors/xmss.json");
        rec = _key(".recovery");
        dev = _key(".device");
        account = new QuantaAccount(ENTRY_POINT, rec.root, rec.pkSeed, rec.height);
        vm.deal(address(account), 10 ether);
    }

    function _key(string memory k) internal view returns (Vec memory v) {
        v.root = vm.parseJsonBytes32(json, string.concat(k, ".root"));
        v.pkSeed = vm.parseJsonBytes32(json, string.concat(k, ".pkSeed"));
        v.height = uint8(vm.parseJsonUint(json, string.concat(k, ".height")));
    }

    function _case(string memory k, uint256 i) internal view returns (uint32 leaf, bytes32 message, bytes memory sig) {
        string memory p = string.concat(k, ".cases[", vm.toString(i), "]");
        leaf = uint32(vm.parseJsonUint(json, string.concat(p, ".leaf")));
        message = vm.parseJsonBytes32(json, string.concat(p, ".message"));
        sig = vm.parseJsonBytes(json, string.concat(p, ".signature"));
    }

    /// Validates the way the EntryPoint does, in the signature's own nonce lane.
    function _validate(bytes memory signature, bytes32 hash) internal returns (uint256) {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = signature;
        op.nonce = signature.length >= 32 ? uint256(bytes32(signature)) << 64 : 0;
        op.callData = abi.encodePacked(QuantaAccount.executeUserOp.selector);
        vm.prank(ENTRY_POINT);
        return account.validateUserOp(op, hash, 0);
    }

    /// Runs `calls` as an operation signed by `slot` at leaf 0, the way the
    /// EntryPoint does after validation. Use _prime first so leaf 0 is validated.
    function _exec(uint256 slot, QuantaAccount.Call[] memory calls) internal {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = abi.encode(slot, uint256(0));
        op.callData = abi.encodePacked(QuantaAccount.executeUserOp.selector, abi.encode(calls));
        vm.prank(ENTRY_POINT);
        account.executeUserOp(op, bytes32(0));
    }

    /// Validate leaf 0 of slot 0, 1 or 2 once, with that slot's vectors.
    function _prime(uint256 slot) internal {
        if (_nextLeaf(slot) != 0) return;
        (, bytes32 message, bytes memory sig) = _case(slot == 0 ? ".recovery" : slot == 1 ? ".device" : ".device2", 0);
        require(_validate(sig, message) == 0, "prime failed");
    }

    function _self(uint256 slot, bytes memory data) internal {
        _prime(slot);
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(address(account), 0, data);
        _exec(slot, calls);
    }

    /// _self, expecting `err`. Primes first so the expected revert is the execution.
    function _selfRevert(uint256 slot, bytes memory data, bytes4 err) internal {
        _prime(slot);
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(address(account), 0, data);
        vm.expectRevert(err);
        _exec(slot, calls);
    }

    function _selfRevertTo(uint256 slot, address target, bytes memory data) internal {
        _prime(slot);
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(target, 0, data);
        vm.expectRevert(QuantaAccount.ForbiddenCall.selector);
        _exec(slot, calls);
    }

    function _addDevice() internal {
        _self(0, abi.encodeCall(QuantaAccount.addKey, (1, dev.root, dev.pkSeed, dev.height)));
    }

    function _nextLeaf(uint256 slot) internal view returns (uint32 n) {
        (,, n,,) = account.keys(slot);
    }

    function test_AcceptsSdkSignaturesInOrder() public {
        for (uint256 i; i < 4; ++i) {
            (uint32 leaf, bytes32 message, bytes memory sig) = _case(".recovery", i);
            assertEq(_validate(sig, message), 0, "valid signature rejected");
            assertEq(_nextLeaf(0), leaf + 1);
        }
        assertEq(account.remainingSignatures(0), 0);
    }

    function test_DevicesHaveIndependentCounters() public {
        _addDevice();
        (, bytes32 m6, bytes memory s6) = _case(".recovery", 2);
        assertEq(_validate(s6, m6), 0);
        // Device leaf 1 is still fresh even though recovery moved past it.
        (, bytes32 m1, bytes memory s1) = _case(".device", 1);
        assertEq(_validate(s1, m1), 0);
        assertEq(_nextLeaf(0), 7);
        assertEq(_nextLeaf(1), 2);
    }

    function test_SignatureOnlyValidForItsSlot() public {
        _addDevice();
        (, bytes32 message, bytes memory sig) = _case(".device", 0);
        sig[31] = 0x00; // claim slot 0 with a device signature
        assertEq(_validate(sig, message), 1);
        sig[31] = 0x02; // empty slot
        assertEq(_validate(sig, message), 1);
    }

    function test_RejectsLeafReuse() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 1);
        assertEq(_validate(sig, message), 0);
        assertEq(_validate(sig, message), 1, "leaf reused");
    }

    function test_RejectsLowerLeafAfterSkip() public {
        (, bytes32 m6, bytes memory s6) = _case(".recovery", 2);
        (, bytes32 m1, bytes memory s1) = _case(".recovery", 1);
        assertEq(_validate(s6, m6), 0);
        assertEq(_validate(s1, m1), 1, "burned leaf accepted");
    }

    function test_RejectsWrongMessage() public {
        (,, bytes memory sig) = _case(".recovery", 0);
        assertEq(_validate(sig, keccak256("other op")), 1);
        assertEq(_nextLeaf(0), 0, "failed validation consumed a leaf");
    }

    /// Any single bit flip anywhere, head words included, fails cleanly.
    function testFuzz_RejectsAnyBitFlip(uint256 bit) public {
        _addDevice();
        (, bytes32 message, bytes memory sig) = _case(".device", 0);
        bit = bound(bit, 0, sig.length * 8 - 1);
        sig[bit / 8] = sig[bit / 8] ^ bytes1(uint8(1) << uint8(bit % 8));
        assertEq(_validate(sig, message), 1);
        assertEq(_nextLeaf(1), 0);
    }

    function test_RejectsNonCanonicalEncodings() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 0);
        assertEq(_validate(bytes.concat(sig, bytes32(0)), message), 1, "trailing bytes");
        assertEq(_validate("", message), 1, "empty");
        assertEq(_validate(new bytes(127), message), 1, "short");
        bytes memory dirty = bytes.concat(sig);
        dirty[32] = 0x01; // leaf word with high bits set
        assertEq(_validate(dirty, message), 1, "dirty leaf");
        dirty = bytes.concat(sig);
        dirty[0] = 0x01; // slot word with high bits set
        assertEq(_validate(dirty, message), 1, "dirty slot");
        assertEq(_validate(sig, message), 0, "canonical form still valid");
    }

    function test_SignatureIsBoundToItsRoot() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 0);
        // Same seed and leaf keys, but the account expects another root.
        QuantaAccount other = new QuantaAccount(ENTRY_POINT, keccak256("other root"), rec.pkSeed, rec.height);
        PackedUserOperation memory op;
        op.signature = sig;
        op.callData = abi.encodePacked(QuantaAccount.executeUserOp.selector);
        vm.prank(ENTRY_POINT);
        assertEq(other.validateUserOp(op, message, 0), 1);
    }

    function test_OnlyEntryPointCanValidateAndExecute() public {
        PackedUserOperation memory op;
        vm.expectRevert(QuantaAccount.NotEntryPoint.selector);
        account.validateUserOp(op, bytes32(0), 0);
        vm.expectRevert(QuantaAccount.NotEntryPoint.selector);
        account.executeUserOp(op, bytes32(0));
    }

    function test_PaysPrefund() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 0);
        PackedUserOperation memory op;
        op.signature = sig;
        op.callData = abi.encodePacked(QuantaAccount.executeUserOp.selector);
        vm.prank(ENTRY_POINT);
        account.validateUserOp(op, message, 1 ether);
        assertEq(ENTRY_POINT.balance, 1 ether);
    }

    function test_ExecutesBatchesAndBubblesReverts() public {
        _prime(0);
        Target t = new Target();
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(address(t), 1 ether, abi.encodeCall(Target.set, (42)));
        _exec(0, calls);
        assertEq(t.value(), 42);
        assertEq(address(t).balance, 1 ether);

        calls = new QuantaAccount.Call[](2);
        calls[0] = QuantaAccount.Call(address(t), 0, abi.encodeCall(Target.set, (1)));
        calls[1] = QuantaAccount.Call(address(t), 0, abi.encodeCall(Target.boom, ()));
        vm.expectRevert(bytes("boom"));
        _exec(0, calls);
    }

    function test_KeyManagementOnlyInsideASignedOperation() public {
        vm.expectRevert(QuantaAccount.NotSelf.selector);
        account.addKey(1, dev.root, dev.pkSeed, dev.height);
        // Even the account calling itself outside executeUserOp has no signer.
        vm.prank(address(account));
        vm.expectRevert(QuantaAccount.NotSelf.selector);
        account.addKey(1, dev.root, dev.pkSeed, dev.height);
    }

    function test_DeviceCanNotTouchTheRecoveryKey() public {
        _addDevice();
        // No way to name slot 0: addKey refuses it, rotateKey only rotates the signer.
        _selfRevert(
            1,
            abi.encodeCall(QuantaAccount.addKey, (0, keccak256("r"), keccak256("s"), 10)),
            QuantaAccount.InvalidKey.selector
        );
        _selfRevert(1, abi.encodeCall(QuantaAccount.removeKey, (0)), QuantaAccount.InvalidKey.selector);
        _selfRevert(1, abi.encodeCall(QuantaAccount.resetDevices, ()), QuantaAccount.NotRecovery.selector);

        _self(1, abi.encodeCall(QuantaAccount.rotateKey, (keccak256("d2"), keccak256("d2s"), 10)));
        (bytes32 r0,,,,) = account.keys(0);
        (bytes32 r1,,,,) = account.keys(1);
        assertEq(r0, rec.root, "recovery changed");
        assertEq(r1, keccak256("d2"), "device did not rotate itself");
    }

    function test_AddKeyNeverOverwrites() public {
        _addDevice();
        _selfRevert(
            0,
            abi.encodeCall(QuantaAccount.addKey, (1, keccak256("x"), keccak256("y"), 10)),
            QuantaAccount.SlotTaken.selector
        );
    }

    function test_RemoveDeviceRevokesIt() public {
        _addDevice();
        _self(0, abi.encodeCall(QuantaAccount.removeKey, (1)));
        (, bytes32 message, bytes memory sig) = _case(".device", 0);
        assertEq(_validate(sig, message), 1, "removed device still signs");
        // and its key can never come back
        _selfRevert(
            0,
            abi.encodeCall(QuantaAccount.addKey, (1, dev.root, dev.pkSeed, dev.height)),
            QuantaAccount.InvalidKey.selector
        );
    }

    function test_RemovedSignerCanNotExecuteLaterInTheBundle() public {
        _addDevice();
        _prime(1); // validated while live...
        _self(0, abi.encodeCall(QuantaAccount.removeKey, (1))); // ...then removed earlier in the bundle
        Target t = new Target();
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(address(t), 0, abi.encodeCall(Target.set, (7)));
        vm.expectRevert(QuantaAccount.RevokedSigner.selector);
        _exec(1, calls);
    }

    function test_RefilledSlotDoesNotRevive_ARevokedSigner() public {
        // A thief's key in slot 1 validated an op; a restore then resets devices
        // and puts the owner's new key into the same slot, earlier in the bundle.
        _addDevice();
        _prime(1);
        _self(0, abi.encodeCall(QuantaAccount.resetDevices, ()));
        _self(0, abi.encodeCall(QuantaAccount.addKey, (1, keccak256("owner"), keccak256("owner seed"), 10)));
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(address(account), 0, abi.encodeCall(QuantaAccount.removeKey, (1)));
        vm.expectRevert(QuantaAccount.RevokedSigner.selector);
        _exec(1, calls);
    }

    function test_OnlyExecuteUserOpCallDataValidates() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 0);
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = sig;
        // A direct call (here validateUserOp itself, which a thief could use to
        // burn another key's leaf during execution) is never a valid operation.
        op.callData = abi.encodeCall(QuantaAccount.validateUserOp, (op, message, 0));
        vm.prank(ENTRY_POINT);
        assertEq(account.validateUserOp(op, message, 0), 1);
        assertEq(_nextLeaf(0), 0, "leaf burned by a non executeUserOp op");
    }

    function test_EntryPointOnlyForDepositsAndWithdrawals() public {
        _selfRevertTo(0, ENTRY_POINT, abi.encodeWithSignature("incrementNonce(uint192)", uint192(0)));
        // Deposits and withdrawals are allowed.
        _prime(0);
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](2);
        calls[0] = QuantaAccount.Call(ENTRY_POINT, 0, abi.encodeWithSignature("depositTo(address)", address(account)));
        calls[1] = QuantaAccount.Call(
            ENTRY_POINT, 0, abi.encodeWithSignature("withdrawTo(address,uint256)", address(this), 0)
        );
        _exec(0, calls);
    }

    function test_NonceLaneMustMatchSlot() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 0);
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = sig;
        op.callData = abi.encodePacked(QuantaAccount.executeUserOp.selector);
        op.nonce = uint256(3) << 64; // slot 0 signature in lane 3
        vm.prank(ENTRY_POINT);
        assertEq(account.validateUserOp(op, message, 0), 1);
        assertEq(_nextLeaf(0), 0);
    }

    function test_DevicesAddedByDevicesWaitADay() public {
        _addDevice(); // added by recovery: active at once
        (, bytes32 m, bytes memory sig) = _case(".device", 0);
        assertEq(_validate(sig, m), 0);

        _self(1, abi.encodeCall(QuantaAccount.addKey, (5, keccak256("d5"), keccak256("d5s"), 10)));
        (,,,, uint40 activeAfter) = account.keys(5);
        assertEq(activeAfter, block.timestamp + account.DEVICE_DELAY());

        // Recovery adds without delay.
        _self(0, abi.encodeCall(QuantaAccount.addKey, (6, keccak256("d6"), keccak256("d6s"), 10)));
        (,,,, uint40 a6) = account.keys(6);
        assertEq(a6, 0);
    }

    function test_PendingKeyReturnsValidAfter() public {
        // device2 (slot 2) is added by recovery, then adds the device vectors' key to slot 1.
        Vec memory d2 = _key(".device2");
        _self(0, abi.encodeCall(QuantaAccount.addKey, (2, d2.root, d2.pkSeed, d2.height)));
        _self(2, abi.encodeCall(QuantaAccount.addKey, (1, dev.root, dev.pkSeed, dev.height)));
        (, bytes32 message, bytes memory sig) = _case(".device", 0);
        assertEq(_validate(sig, message), uint256(block.timestamp + 1 days) << 208, "validAfter not returned");
    }

    function test_RecoveryRotatesItselfAndResetsDevices() public {
        _addDevice();
        _self(0, abi.encodeCall(QuantaAccount.addKey, (5, keccak256("d5"), keccak256("d5s"), 10)));
        _self(0, abi.encodeCall(QuantaAccount.resetDevices, ()));
        (bytes32 r1,,,,) = account.keys(1);
        (bytes32 r5,,,,) = account.keys(5);
        assertEq(r1, bytes32(0));
        assertEq(r5, bytes32(0));

        _self(0, abi.encodeCall(QuantaAccount.rotateKey, (keccak256("r2"), keccak256("s2"), 12)));
        (bytes32 r0,,, uint8 h,) = account.keys(0);
        assertEq(r0, keccak256("r2"));
        assertEq(h, 12);
    }

    function test_NeverReusesASeedInAnySlot() public {
        _selfRevert(
            0,
            abi.encodeCall(QuantaAccount.addKey, (3, keccak256("x"), rec.pkSeed, rec.height + 1)),
            QuantaAccount.InvalidKey.selector
        );
    }

    function test_RejectsBadKeys() public {
        vm.expectRevert(QuantaAccount.InvalidKey.selector);
        new QuantaAccount(ENTRY_POINT, bytes32(0), rec.pkSeed, 4);
        vm.expectRevert(QuantaAccount.InvalidKey.selector);
        new QuantaAccount(ENTRY_POINT, rec.root, rec.pkSeed, 21);
        _selfRevert(
            0, abi.encodeCall(QuantaAccount.addKey, (16, dev.root, dev.pkSeed, 4)), QuantaAccount.InvalidKey.selector
        );
    }

    function test_FactoryIsDeterministicAndIdempotent() public {
        QuantaFactory f = new QuantaFactory(ENTRY_POINT);
        address predicted = f.getAddress(rec.root, rec.pkSeed, rec.height);
        assertEq(address(f.createAccount(rec.root, rec.pkSeed, rec.height)), predicted);
        assertEq(address(f.createAccount(rec.root, rec.pkSeed, rec.height)), predicted);
        assertTrue(f.getAddress(keccak256("other"), rec.pkSeed, rec.height) != predicted, "key not bound to address");
    }

    function test_GasResetDevicesWorstCase() public {
        for (uint256 i = 1; i < 16; ++i) {
            _self(
                0, abi.encodeCall(QuantaAccount.addKey, (i, keccak256(abi.encode(i)), keccak256(abi.encode(i, 1)), 10))
            );
        }
        QuantaAccount.Call[] memory calls = new QuantaAccount.Call[](1);
        calls[0] = QuantaAccount.Call(address(account), 0, abi.encodeCall(QuantaAccount.resetDevices, ()));
        uint256 g = gasleft();
        _exec(0, calls);
        emit log_named_uint("resetDevices with 15 devices", g - gasleft());
    }

    function test_GasValidateUserOp() public {
        (, bytes32 message, bytes memory sig) = _case(".recovery", 0);
        uint256 g = gasleft();
        _validate(sig, message);
        emit log_named_uint("validateUserOp gas (height 4)", g - gasleft());
    }
}
