// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";

import {EntryPoint} from "account-abstraction/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {IStakeManager} from "account-abstraction/contracts/interfaces/IStakeManager.sol";
import {PackedUserOperation} from "account-abstraction/contracts/interfaces/PackedUserOperation.sol";

import {Constants} from "./Constants.sol";
import {MLDSA44Signer} from "./MLDSA44Signer.sol";
import {F1600Helper} from "../script/F1600Helper.sol";

import {ZKNOX_ERC4337_account} from "../src/ZKNOX_ERC4337_account.sol";
import {ZKNOX_dilithium44} from "ETHDILITHIUM/src/dilithium44/ZKNOX_dilithium44.sol";
import {ECDSAr1Verifier} from "InterfaceVerifier/VerifierECDSAr1.sol";

contract TestERC4337_Account is Test {
    ZKNOX_ERC4337_account public account;
    IEntryPoint public entryPoint;
    TestTarget target;

    address public owner;
    // the expanded ML-DSA-44 key (21,216 bytes) the account is committed to, carried by every signature
    bytes postQuantumKey;
    bytes postQuantumSecretKey;

    MLDSA44Signer signer = new MLDSA44Signer();

    function setUp() public {
        address helper = F1600Helper.deploy(vm);
        address postQuantumLogicAddress = address(new ZKNOX_dilithium44(helper));
        address preQuantumLogicAddress = address(new ECDSAr1Verifier());

        // Actually deploying the v0.8 EntryPoint
        entryPoint = new EntryPoint();

        (uint256 x, uint256 y) = vm.publicKeyP256(Constants.SEED_PREQUANTUM);
        bytes memory preQuantumPubKey = abi.encodePacked(x, y);
        (bytes memory publicKey, bytes memory secretKey) = signer.keygen(Constants.SEED_POSTQUANTUM_STR);
        postQuantumSecretKey = secretKey;
        postQuantumKey = signer.expandKey(publicKey);

        // Deploy the Smart Account
        account = new ZKNOX_ERC4337_account(
            entryPoint, preQuantumPubKey, postQuantumKey, preQuantumLogicAddress, postQuantumLogicAddress
        );
        assertEq(account.postQuantumPubKeyHash(), keccak256(postQuantumKey), "account commits to the expanded key");

        // Deploy TestTarget
        target = new TestTarget();

        // Fund the account
        vm.deal(address(account), 10 ether);

        owner = 0x1234567890123456789012345678901234567890;
    }

    /// @notice Signs the userOpHash with both MLDSA and ECDSA-r1; the signature carries the key
    function _sign(bytes32 userOpHash) internal returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(Constants.SEED_PREQUANTUM, userOpHash);
        bytes memory preQuantumSig = abi.encodePacked(r, s);
        bytes memory postQuantumSig = signer.signHash(postQuantumSecretKey, userOpHash);
        return abi.encode(preQuantumSig, postQuantumKey, postQuantumSig);
    }

    function testValidateUserOpSuccess() public {
        // Create a UserOperation
        PackedUserOperation memory userOp = _createUserOp();

        // Generate the userOpHash
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        userOp.signature = _sign(userOpHash);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        // Check that validation succeeded (0 = success)
        assertEq(validationData, 0, "Signature validation should succeed");
    }

    function testValidateUserOpInvalidSignature() public {
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        // Create invalid signatures
        (bytes32 r, bytes32 s) = (bytes32(0), bytes32(0));
        bytes memory invalidPreQuantumSig = abi.encodePacked(r, s);
        bytes memory invalidPostQuantumSig = hex"000000";
        userOp.signature = abi.encode(invalidPreQuantumSig, postQuantumKey, invalidPostQuantumSig);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        // Check that validation failed (1 = SIG_VALIDATION_FAILED)
        assertEq(validationData, 1, "Invalid signature should fail");
    }

    function testValidateUserOpWrongPostQuantumSignature() public {
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        // a valid pre-quantum signature, and a well-formed post-quantum signature of another hash
        (bytes32 r, bytes32 s) = vm.signP256(Constants.SEED_PREQUANTUM, userOpHash);
        bytes memory preQuantumSig = abi.encodePacked(r, s);
        bytes memory postQuantumSig = signer.signHash(postQuantumSecretKey, ~userOpHash);
        userOp.signature = abi.encode(preQuantumSig, postQuantumKey, postQuantumSig);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        assertEq(validationData, 1, "Post-quantum signature of another hash should fail");
    }

    function testValidateUserOpWrongPostQuantumKey() public {
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        // a valid hybrid signature under another ML-DSA key: the key does not match the commitment
        (bytes memory otherPublicKey, bytes memory otherSecretKey) =
            signer.keygen("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        bytes memory otherKey = signer.expandKey(otherPublicKey);
        (bytes32 r, bytes32 s) = vm.signP256(Constants.SEED_PREQUANTUM, userOpHash);
        bytes memory preQuantumSig = abi.encodePacked(r, s);
        bytes memory postQuantumSig = signer.signHash(otherSecretKey, userOpHash);
        userOp.signature = abi.encode(preQuantumSig, otherKey, postQuantumSig);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        assertEq(validationData, 1, "A key other than the committed one should fail");
    }

    function testExecute() public {
        // Create a UserOperation
        PackedUserOperation memory userOp = _createUserOp();

        // Generate the userOpHash
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        userOp.signature = _sign(userOpHash);

        // Create an array with a single UserOperation
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        vm.expectEmit(true, false, false, false, address(entryPoint));
        emit IStakeManager.Deposited(address(account), 0);
        emit IEntryPoint.BeforeExecution();
        emit TestTarget.Hello("Hello from UserOp");
        emit IEntryPoint.UserOperationEvent(userOpHash, address(account), address(0), 0, true, 0, 0);

        // Call handleOps on the EntryPoint
        uint256 gasStart = gasleft();
        address eoa = makeAddr("eoa");
        vm.prank(eoa, eoa);
        entryPoint.handleOps(ops, payable(owner));
        uint256 gasUsed = gasStart - gasleft();
        console.log("Gas used:", gasUsed);

        assertEq(target.lastGreeting(), "Hello from UserOp", "Target call should succeed");
    }

    function _createUserOp() internal view returns (PackedUserOperation memory) {
        // Encode the call to sayHello
        bytes memory callData = abi.encodeWithSelector(
            account.execute.selector, address(target), 0, abi.encodeWithSignature("sayHello(string)", "Hello from UserOp")
        );

        return PackedUserOperation({
            sender: address(account),
            nonce: 0,
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(abi.encodePacked(uint128(20_000_000), uint128(500_000))),
            preVerificationGas: 100000,
            gasFees: bytes32(abi.encodePacked(uint128(1 gwei), uint128(2 gwei))),
            paymasterAndData: "",
            signature: ""
        });
    }
}

contract TestTarget {
    event Hello(string greeting);
    string public lastGreeting;

    function sayHello(string memory greeting) external {
        lastGreeting = greeting;
        emit Hello(greeting);
    }
}
