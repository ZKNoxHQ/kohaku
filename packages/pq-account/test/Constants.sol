// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

/// @notice Fixed test seeds. The pre-quantum one is the private key of the
///         ECDSA signer (k1 or r1), the post-quantum one is the 32-byte seed
///         of the ML-DSA / Falcon key generation, so that the tests run on the
///         same keys every time.
library Constants {
    uint256 constant SEED_PREQUANTUM = 0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef;
    address constant ADDR_PREQUANTUM = 0xC96aAa54E2d44c299564da76e1cD3184A2386B8D;
    uint256 constant SEED_POSTQUANTUM = 0xcafecafecafecafecafecafecafecafecafecafecafecafecafecafecafecafe;
    string constant SEED_POSTQUANTUM_STR = "cafecafecafecafecafecafecafecafecafecafecafecafecafecafecafecafe";
}
