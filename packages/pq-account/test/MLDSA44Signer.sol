// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";

/// @title MLDSA44Signer
/// @notice Test helper: ML-DSA-44 key generation, key expansion and signing
///         through the JavaScript signer of ETHDILITHIUM
///         (`lib/ETHDILITHIUM/js/sign44.js`, on paulmillr's noble-post-quantum) via
///         `vm.ffi`. Needs node and `npm ci` in `lib/ETHDILITHIUM/js`
///         (`make install`).
/// @dev NOT FOR PRODUCTION USE - testing and development only
contract MLDSA44Signer is Test {
    string internal constant SIGNER = "lib/ETHDILITHIUM/js/sign44.js";

    function _run(string[] memory args) internal returns (string memory json) {
        string[] memory cmds = new string[](args.length + 2);
        cmds[0] = "node";
        cmds[1] = SIGNER;
        for (uint256 i = 0; i < args.length; i++) {
            cmds[i + 2] = args[i];
        }
        json = string(vm.ffi(cmds));
    }

    /// @notice FIPS 204 key generation from a 32-byte seed (hex, with or without 0x).
    /// @return publicKey the 1312-byte ML-DSA-44 public key
    /// @return secretKey the 2560-byte secret key
    function keygen(string memory seedHex) external returns (bytes memory publicKey, bytes memory secretKey) {
        string[] memory args = new string[](2);
        args[0] = "keygen";
        args[1] = seedHex;
        string memory json = _run(args);
        publicKey = vm.parseJsonBytes(json, ".publicKey");
        secretKey = vm.parseJsonBytes(json, ".secretKey");
    }

    /// @notice Expands a public key into the 21,216-byte form the verifier
    ///         takes (`ZKNOX_dilithium44.setKey`), the `postQuantumPubKey` of the account.
    function expandKey(bytes memory publicKey) external returns (bytes memory expanded) {
        string[] memory args = new string[](2);
        args[0] = "setkey";
        args[1] = vm.toString(publicKey);
        expanded = vm.parseJsonBytes(_run(args), ".setKeyData");
    }

    /// @notice Signs a 32-byte hash (empty context), hedged: the 2420-byte
    ///         signature checked by `verify(pk, bytes32 hash, signature)`.
    function signHash(bytes memory secretKey, bytes32 hash) external returns (bytes memory signature) {
        string[] memory args = new string[](3);
        args[0] = "sign-hash";
        args[1] = vm.toString(secretKey);
        args[2] = vm.toString(hash);
        signature = vm.parseJsonBytes(_run(args), ".signature");
    }
}
