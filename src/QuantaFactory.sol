// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {QuantaAccount} from "./QuantaAccount.sol";

/// @title QuantaFactory
/// @notice Deterministic CREATE2 deployer for QuantaAccount, used as the
///         ERC 4337 initCode factory. The key is part of the init code hash,
///         so a counterfactual address can only ever be deployed with its own key.
///         There is no salt: one key gets exactly one account per chain, so a
///         key set never has two independent leaf counters.
contract QuantaFactory {
    address public immutable entryPoint;

    constructor(address entryPoint_) {
        entryPoint = entryPoint_;
    }

    function createAccount(bytes32 root, bytes32 pkSeed, uint8 height) external returns (QuantaAccount account) {
        address predicted = getAddress(root, pkSeed, height);
        if (predicted.code.length != 0) return QuantaAccount(payable(predicted));
        account = new QuantaAccount{salt: bytes32(0)}(entryPoint, root, pkSeed, height);
    }

    function getAddress(bytes32 root, bytes32 pkSeed, uint8 height) public view returns (address) {
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(QuantaAccount).creationCode, abi.encode(entryPoint, root, pkSeed, height)));
        return
            address(
                uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(0), initCodeHash))))
            );
    }
}
