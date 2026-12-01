// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {QuantaRescue, IEntryPoint} from "../src/QuantaRescue.sol";

contract DeployRescue is Script {
    address constant ENTRY_POINT_V07 = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    bytes32 constant SALT = keccak256("quanta.rescue.v5.5");

    function run() external returns (QuantaRescue rescue) {
        vm.startBroadcast();
        rescue = new QuantaRescue{salt: SALT}(IEntryPoint(ENTRY_POINT_V07));
        vm.stopBroadcast();
        console.log("QuantaRescue", address(rescue));
    }
}
