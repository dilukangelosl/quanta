// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {QuantaFactory} from "../src/QuantaFactory.sol";
import {QuantaRescue, IEntryPoint} from "../src/QuantaRescue.sol";

/// Deterministic deployment through the canonical CREATE2 deployer, so the
/// contracts have the same addresses on every chain that has EntryPoint v0.7.
///
///   forge script script/Deploy.s.sol --rpc-url <rpc> --private-key $DEPLOYER_KEY --broadcast
contract Deploy is Script {
    address constant ENTRY_POINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 constant SALT = keccak256("quanta.factory.v5.1");

    function run() external returns (QuantaFactory factory, QuantaRescue rescue) {
        require(ENTRY_POINT_V07.code.length != 0, "EntryPoint v0.7 missing");
        vm.startBroadcast();
        factory = new QuantaFactory{salt: SALT}(ENTRY_POINT_V07);
        rescue = new QuantaRescue{salt: SALT}(IEntryPoint(ENTRY_POINT_V07));
        vm.stopBroadcast();
        console.log("QuantaFactory", address(factory));
        console.log("QuantaRescue", address(rescue));
    }
}
