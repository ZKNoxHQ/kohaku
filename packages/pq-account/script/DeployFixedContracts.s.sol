// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {console} from "forge-std/Test.sol";

import {BaseScript} from "./BaseScript.sol";
import {F1600Helper} from "./F1600Helper.sol";

import {ZKNOX_dilithium44} from "ETHDILITHIUM/src/dilithium44/ZKNOX_dilithium44.sol";

import {ECDSAk1Verifier} from "../lib/InterfaceVerifier/src/VerifierECDSAk1.sol";
import {ECDSAr1Verifier} from "../lib/InterfaceVerifier/src/VerifierECDSAr1.sol";

import {ZKNOX_falcon} from "ETHFALCON/src/ZKNOX_falcon.sol";

abstract contract VerifierDeployer is BaseScript {
    /// @notice the deterministic CREATE2 deployer forge scripts use for `new X{salt: s}()`
    address constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    string internal saltLabel;
    string internal verifierKey; // json key name

    // set by run() for deployContract: the deployments file and the network being deployed to
    string internal json;
    string internal network;

    function deployContract(bytes32 salt) internal virtual returns (address);

    /// @notice the address recorded in deployments.json for `key` on the current network
    function deployedVerifier(string memory key) internal view returns (address) {
        return vm.parseJsonAddress(json, string.concat(".", network, ".verifiers.", key, ".address"));
    }

    function run() external returns (address) {
        json = vm.readFile("deployments/deployments.json");

        if (block.chainid == 11155111) network = "sepolia";
        else if (block.chainid == 1) network = "mainnet";
        else if (block.chainid == 421614) network = "arbitrumSepolia";
        else if (block.chainid == 84532) network = "baseSepolia";
        else revert("Unsupported chain");

        string memory basePath = string.concat(".", network, ".verifiers.", verifierKey);

        bytes32 salt = keccak256(abi.encodePacked(saltLabel));

        console.log("Deploying", verifierKey, "on", network);
        console.log("Salt label:", saltLabel);
        console.log("Salt:", vm.toString(salt));

        vm.startBroadcast();
        address deployed = deployContract(salt);
        vm.stopBroadcast();

        console.log("Deployed at:", deployed);

        string memory out = vm.serializeAddress(verifierKey, "address", deployed);
        out = vm.serializeBytes32(verifierKey, "salt", salt);
        out = vm.serializeString(verifierKey, "saltLabel", saltLabel);

        vm.writeJson(out, "deployments/deployments.json", basePath);

        console.log("deployments.json updated at", basePath);

        return deployed;
    }
}

/// @notice The Keccak-f[1600] helper the ML-DSA verifier is bound to (by code
///         hash). Raw runtime from the ETHDILITHIUM submodule, deployed with
///         CREATE2 through the deterministic deployer. Deploy first.
contract F1600FixedContract is VerifierDeployer {
    constructor() {
        saltLabel = "ZKNOX_F1600_HELPER_V0_0_1";
        verifierKey = "f1600";
    }

    function deployContract(bytes32 salt) internal override returns (address) {
        bytes memory initCode = F1600Helper.initCode(vm);
        (bool ok, bytes memory ret) = CREATE2_DEPLOYER.call(abi.encodePacked(salt, initCode));
        require(ok, "f1600: CREATE2 failed");
        address helper = address(bytes20(ret));
        require(helper.codehash == F1600Helper.CODEHASH, "f1600: unexpected code hash");
        return helper;
    }
}

/// @notice The ML-DSA-44 verifier of ETHDILITHIUM (`for-audit`): the expanded
///         key in the calldata of every verification, nothing stored per key.
///         The accounts use it directly. Needs `f1600`.
///         (`mldsa` in deployments.json is the former verifier, ZKNOX_dilithium.)
contract MLDSA44FixedContract is VerifierDeployer {
    constructor() {
        saltLabel = "ZKNOX_MLDSA44_VERIFIER_V0_0_1";
        verifierKey = "mldsa44";
    }

    function deployContract(bytes32 salt) internal override returns (address) {
        address helper = deployedVerifier("f1600");
        console.log("f1600 helper:", helper);
        return address(new ZKNOX_dilithium44{salt: salt}(helper));
    }
}

contract FALCONFixedContract is VerifierDeployer {
    constructor() {
        saltLabel = "ZKNOX_FALCON_VERIFIER_V0_0_10";
        verifierKey = "falcon";
    }

    function deployContract(bytes32 salt) internal override returns (address) {
        return address(new ZKNOX_falcon{salt: salt}());
    }
}

contract ECDSAk1FixedContract is VerifierDeployer {
    constructor() {
        saltLabel = "ZKNOX_ECDSA_K1_VERIFIER_V0_0_1";
        verifierKey = "ecdsa_k1";
    }

    function deployContract(bytes32 salt) internal override returns (address) {
        return address(new ECDSAk1Verifier{salt: salt}());
    }
}

contract ECDSAr1FixedContract is VerifierDeployer {
    constructor() {
        saltLabel = "ZKNOX_ECDSA_R1_VERIFIER_V0_0_1";
        verifierKey = "ecdsa_r1";
    }

    function deployContract(bytes32 salt) internal override returns (address) {
        return address(new ECDSAr1Verifier{salt: salt}());
    }
}
