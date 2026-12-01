// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {QuantaPaymaster} from "../src/QuantaPaymaster.sol";

/// Deterministic deployment of the recovery reset paymaster.
///
///   ACCOUNT_CODEHASH=0x... forge script script/DeployPaymaster.s.sol --rpc-url <rpc> --private-key $DEPLOYER_KEY --broadcast
contract DeployPaymaster is Script {
    address constant ENTRY_POINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 constant SALT = keccak256("quanta.paymaster.v5.13");

    function run() external returns (QuantaPaymaster paymaster) {
        bytes32 codeHash = vm.envBytes32("ACCOUNT_CODEHASH");
        vm.startBroadcast();
        paymaster = new QuantaPaymaster{salt: SALT}(ENTRY_POINT_V07, codeHash, vm.envAddress("RELAYER"));
        vm.stopBroadcast();
        console.log("QuantaPaymaster", address(paymaster));
    }
}
