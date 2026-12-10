// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.25;

import {Test, Vm, console} from "forge-std/Test.sol";

import {EntryPoint} from "account-abstraction/contracts/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {IStakeManager} from "account-abstraction/contracts/interfaces/IStakeManager.sol";
import {PackedUserOperation} from "account-abstraction/contracts/interfaces/PackedUserOperation.sol";

import {Strings} from "openzeppelin-contracts/contracts/utils/Strings.sol";

import {ZKNOX_ERC4337_account} from "../src/ZKNOX_ERC4337_account.sol";

import {PythonSigner} from "ETHFALCON/test/ZKNOX_PythonSigner.sol";
import {_packSignature} from "ETHFALCON/src/ZKNOX_common.sol";
import {Constants} from "./Constants.sol";
import {ZKNOX_falcon} from "ETHFALCON/src/ZKNOX_falcon.sol";
import {ECDSAr1Verifier} from "InterfaceVerifier/VerifierECDSAr1.sol";

function bytes32ToHex(bytes32 value) pure returns (string memory) {
    return Strings.toHexString(uint256(value), 32);
}

contract TestERC4337_Account is Test {
    ZKNOX_ERC4337_account public account;
    IEntryPoint public entryPoint;
    TestTarget target;

    address public owner;
    // the post-quantum key material the account is committed to and every signature carries:
    // whatever `ZKNOX_falcon.setKey` returned (the 20-byte SSTORE2 pointer of the key), read from the creation event
    bytes postQuantumKey;

    PythonSigner pythonSigner = new PythonSigner();

    function setUp() public {
        address postQuantumLogicAddress = address(new ZKNOX_falcon());
        address preQuantumLogicAddress = address(new ECDSAr1Verifier());

        entryPoint = new EntryPoint();

        (uint256 x, uint256 y) = vm.publicKeyP256(Constants.SEED_PREQUANTUM);
        bytes memory preQuantumPubKey = abi.encodePacked(x, y);

        // Signing a nonce to get access to pubkey
        string memory seedStr = Constants.SEED_POSTQUANTUM_STR;
        (uint256[32] memory pkCompact,,) = pythonSigner.sign("lib/ETHFALCON/pythonref", "0xabcd", "NIST", seedStr);
        // `setKey` takes abi.encode(uint256[] ntth), ntth.length == 32 (1,088 bytes)
        uint256[] memory ntth = new uint256[](32);
        for (uint256 i = 0; i < 32; i++) {
            ntth[i] = pkCompact[i];
        }
        bytes memory postQuantumPubKey = abi.encode(ntth);

        // Deploy the Smart Account, and read the key material it committed to
        vm.recordLogs();
        account = new ZKNOX_ERC4337_account(
            entryPoint, preQuantumPubKey, postQuantumPubKey, preQuantumLogicAddress, postQuantumLogicAddress
        );
        postQuantumKey = _postQuantumKeyFromLogs(vm.getRecordedLogs());
        assertEq(postQuantumKey.length, 20, "Falcon setKey returns the pointer of the stored key");
        assertEq(account.postQuantumPubKeyHash(), keccak256(postQuantumKey), "account commits to the key");

        // Deploy TestTarget
        target = new TestTarget();

        // Fund the account
        vm.deal(address(account), 10 ether);

        owner = 0x1234567890123456789012345678901234567890;
    }

    function _postQuantumKeyFromLogs(Vm.Log[] memory logs) internal pure returns (bytes memory) {
        bytes32 topic = keccak256("PostQuantumKeySet(bytes32,bytes)");
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == topic) {
                return abi.decode(logs[i].data, (bytes));
            }
        }
        revert("PostQuantumKeySet not emitted");
    }

    /// @notice Signs the userOpHash with both FNDSA and ECDSA-r1; the signature carries the key pointer
    function _sign(bytes32 userOpHash) internal returns (bytes memory) {
        string memory data = bytes32ToHex(userOpHash);
        (, bytes memory salt, uint256[32] memory s2Compact) =
            pythonSigner.sign("lib/ETHFALCON/pythonref", data, "NIST", Constants.SEED_POSTQUANTUM_STR);
        (bytes32 r, bytes32 s) = vm.signP256(Constants.SEED_PREQUANTUM, userOpHash);
        bytes memory preQuantumSig = abi.encodePacked(r, s);
        bytes memory postQuantumSig = _packSignature(salt, s2Compact);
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
        bytes memory invalidPostQuantumSig = hex"00";
        userOp.signature = abi.encode(invalidPreQuantumSig, postQuantumKey, invalidPostQuantumSig);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        // Check that validation failed (1 = SIG_VALIDATION_FAILED)
        assertEq(validationData, 1, "Invalid signature should fail");
    }

    function testValidateUserOpWrongPostQuantumKey() public {
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        // the right signatures, but another key than the committed one (one bit flipped)
        bytes memory signature = _sign(userOpHash);
        (bytes memory preQuantumSig,, bytes memory postQuantumSig) = abi.decode(signature, (bytes, bytes, bytes));
        bytes memory otherKey = bytes.concat(postQuantumKey);
        otherKey[10] ^= 0x01;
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
