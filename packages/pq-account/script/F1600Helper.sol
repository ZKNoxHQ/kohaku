// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Vm} from "forge-std/Vm.sol";

/// @notice The Keccak-f[1600] helper the ML-DSA verifier of ETHDILITHIUM is
///         bound to (by code hash, checked on every verification). Its raw
///         runtime is committed in the submodule as `test/f1600_170.hex`
///         (fireblocks-labs/evm-ml-dsa-verifier, 21,622 bytes); this library
///         reads it and wraps it in a minimal init code.
library F1600Helper {
    string internal constant RUNTIME_FILE = "lib/ETHDILITHIUM/test/f1600_170.hex";
    uint256 internal constant RUNTIME_BYTES = 21622;

    /// @notice keccak256 of the runtime, the constant `ZKNOX_dilithium44.F1600_CODEHASH` checks against
    bytes32 internal constant CODEHASH = 0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;

    /// @notice Init code returning the helper runtime:
    ///         PUSH2 len; DUP1; PUSH2 0x000b; PUSH0; CODECOPY; PUSH0; RETURN; <runtime>
    function initCode(Vm vm) internal view returns (bytes memory) {
        bytes memory runtime = vm.parseBytes(vm.trim(vm.readFile(RUNTIME_FILE)));
        require(runtime.length == RUNTIME_BYTES, "f1600-170: unexpected runtime size");
        require(keccak256(runtime) == CODEHASH, "f1600-170: unexpected runtime hash");
        return abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
    }

    /// @notice Deploys the helper (tests).
    function deploy(Vm vm) internal returns (address helper) {
        bytes memory code = initCode(vm);
        assembly {
            helper := create(0, add(code, 32), mload(code))
        }
        require(helper != address(0), "f1600-170: CREATE failed");
    }
}
