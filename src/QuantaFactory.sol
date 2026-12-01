// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {QuantaAccount} from "./QuantaAccount.sol";

/// @title QuantaFactory
/// @notice Deterministic CREATE2 deployer for QuantaAccount, used as the
///         ERC 4337 initCode factory. The key is part of the init code hash,
///         so a counterfactual address can only ever be deployed with its own key.
contract QuantaFactory {
    address public immutable entryPoint;

    constructor(address entryPoint_) {
        entryPoint = entryPoint_;
    }

    function createAccount(bytes32 root, bytes32 pkSeed, uint8 height, uint256 salt)
        external
        returns (QuantaAccount account)
    {
        address predicted = getAddress(root, pkSeed, height, salt);
        if (predicted.code.length != 0) return QuantaAccount(payable(predicted));
        account = new QuantaAccount{salt: bytes32(salt)}(entryPoint, root, pkSeed, height);
    }

    function getAddress(bytes32 root, bytes32 pkSeed, uint8 height, uint256 salt) public view returns (address) {
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(QuantaAccount).creationCode, abi.encode(entryPoint, root, pkSeed, height)));
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(salt), initCodeHash))))
        );
    }
}
