// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {BaseAccount, PackedUserOperation} from "account-abstraction/contracts/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/contracts/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";

/**
 * @title ZKNOX_ERC4337_account
 * @notice ERC-4337 account checked by two signatures, a pre-quantum one (ECDSA
 *         k1 or r1) and a post-quantum one (ML-DSA or Falcon), each through an
 *         ISigVerifier logic contract.
 *
 *         The pre-quantum key is small and stored. The post-quantum key is not:
 *         the account stores only `keccak256` of the key material its verifier
 *         wants (`setKey` output: the 21,216-byte expanded key for ML-DSA-44,
 *         the 20-byte SSTORE2 pointer of the key for Falcon), and every userOp signature
 *         carries that key material along with the two signatures,
 *         `abi.encode(preQuantumSig, postQuantumKey, postQuantumSig)`. The key
 *         is checked against the commitment before it is handed to the
 *         verifier, so it is fixed at account creation and never chosen by the
 *         party being verified (ETHDILITHIUM DECISIONS.md ADR-007, ADR-016).
 *         Nothing is written per key beyond 32 bytes, which keeps account
 *         creation cheap once state creation is repriced (EIP-8037).
 */
contract ZKNOX_ERC4337_account is BaseAccount {
    IEntryPoint private _entryPoint;
    bytes public preQuantumPubKey;
    bytes32 public postQuantumPubKeyHash;
    address public preQuantumLogicContractAddress;
    address public postQuantumLogicContractAddress;

    /// @notice The post-quantum key material (as returned by the verifier's
    ///         `setKey`) the account is committed to: what every signature must carry.
    event PostQuantumKeySet(bytes32 indexed keyHash, bytes key);

    constructor(
        IEntryPoint _entryPoint0,
        bytes memory _preQuantumPubKey,
        bytes memory _postQuantumPubKey,
        address _preQuantumLogicContractAddress,
        address _postQuantumLogicContractAddress
    ) {
        _entryPoint = _entryPoint0;
        // prequantum logic and key
        preQuantumLogicContractAddress = _preQuantumLogicContractAddress;
        preQuantumPubKey = ISigVerifier(preQuantumLogicContractAddress).setKey(_preQuantumPubKey);
        // postquantum logic and key: validated by the verifier, committed to by hash
        postQuantumLogicContractAddress = _postQuantumLogicContractAddress;
        bytes memory postQuantumKey = ISigVerifier(postQuantumLogicContractAddress).setKey(_postQuantumPubKey);
        postQuantumPubKeyHash = keccak256(postQuantumKey);
        emit PostQuantumKeySet(postQuantumPubKeyHash, postQuantumKey);
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _entryPoint;
    }

    /// @inheritdoc BaseAccount
    /// @dev userOp.signature = abi.encode(preQuantumSig, postQuantumKey, postQuantumSig)
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        virtual
        override
        returns (uint256 validationData)
    {
        (bytes memory preQuantumSig, bytes memory postQuantumKey, bytes memory postQuantumSig) =
            abi.decode(userOp.signature, (bytes, bytes, bytes));

        // The key handed to the verifier must be the one committed to at creation
        if (keccak256(postQuantumKey) != postQuantumPubKeyHash) {
            return SIG_VALIDATION_FAILED;
        }

        // Verify pre-quantum signature
        ISigVerifier preQuantumCore = ISigVerifier(preQuantumLogicContractAddress);
        if (preQuantumCore.verify(preQuantumPubKey, userOpHash, preQuantumSig) != preQuantumCore.verify.selector) {
            return SIG_VALIDATION_FAILED;
        }

        // Verify post-quantum signature
        ISigVerifier postQuantumCore = ISigVerifier(postQuantumLogicContractAddress);
        if (postQuantumCore.verify(postQuantumKey, userOpHash, postQuantumSig) != postQuantumCore.verify.selector) {
            return SIG_VALIDATION_FAILED;
        }

        return SIG_VALIDATION_SUCCESS;
    }

    receive() external payable {}
    fallback() external payable {}
}
