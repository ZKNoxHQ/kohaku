// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";

import {IEntryPoint} from "account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {IStakeManager} from "account-abstraction/contracts/interfaces/IStakeManager.sol";
import {PackedUserOperation} from "account-abstraction/contracts/interfaces/PackedUserOperation.sol";

import {Constants} from "./Constants.sol";
import {MLDSA44Signer} from "./MLDSA44Signer.sol";

import {ZKNOX_ERC4337_account} from "../src/ZKNOX_ERC4337_account.sol";
import {ZKNOX_AccountFactory} from "../src/ZKNOX_PQFactory.sol";

/// @notice Fork test against the deployed fixed contracts: the `mldsa44_k1`
///         factory of `deployments/deployments.json` for the forked chain
///         creates an account (ML-DSA-44 and ECDSA-k1, the seeds of
///         Constants.sol) and a user operation goes through the canonical
///         EntryPoint. Skipped unless run with `--fork-url` on a chain where
///         that factory is recorded, e.g.
///         forge test --match-path test/ZKNOX_ERC4337_account_onchain_fixed_contracts.t.sol --fork-url $RPC -vv
contract TestERC4337_Account is Test {
    ZKNOX_ERC4337_account public account;
    IEntryPoint public entryPoint;

    address public recipient;
    bool skipped;

    bytes postQuantumKey;
    bytes postQuantumSecretKey;

    MLDSA44Signer signer = new MLDSA44Signer();

    function _network() internal view returns (string memory) {
        if (block.chainid == 11155111) return "sepolia";
        if (block.chainid == 421614) return "arbitrumSepolia";
        if (block.chainid == 84532) return "baseSepolia";
        return "";
    }

    function setUp() public {
        string memory network = _network();
        string memory json = vm.readFile("deployments/deployments.json");
        string memory path = string.concat(".", network, ".accounts.mldsa44_k1.address");
        if (bytes(network).length == 0 || !vm.keyExistsJson(json, path)) {
            skipped = true;
            return;
        }
        ZKNOX_AccountFactory factory = ZKNOX_AccountFactory(vm.parseJsonAddress(json, path));
        entryPoint = factory.ENTRY_POINT();

        (bytes memory publicKey, bytes memory secretKey) = signer.keygen(Constants.SEED_POSTQUANTUM_STR);
        postQuantumSecretKey = secretKey;
        postQuantumKey = signer.expandKey(publicKey);
        bytes memory preQuantumPubKey = abi.encodePacked(Constants.ADDR_PREQUANTUM);

        // the account of these keys (created now on the fork if it does not exist yet)
        account = factory.createAccount(preQuantumPubKey, postQuantumKey);
        console.log("account", address(account));
        assertEq(account.postQuantumPubKeyHash(), keccak256(postQuantumKey));

        // Fund the account
        vm.deal(address(account), 10 ether);

        // simonmasson.eth ;-)
        recipient = 0xdA4e72C962C201D77d515B02dEd76B1a41E1DBab;
    }

    /// @notice Signs the userOpHash with both MLDSA and ECDSA-k1; the signature carries the key
    function _sign(bytes32 userOpHash) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(Constants.SEED_PREQUANTUM, userOpHash);
        bytes memory preQuantumSig = abi.encodePacked(r, s, v);
        bytes memory postQuantumSig = signer.signHash(postQuantumSecretKey, userOpHash);
        return abi.encode(preQuantumSig, postQuantumKey, postQuantumSig);
    }

    function testValidateUserOpSuccess() public {
        if (skipped) vm.skip(true);
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        userOp.signature = _sign(userOpHash);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        // Check that validation succeeded (0 = success)
        assertEq(validationData, 0, "Signature validation should succeed");
    }

    function testValidateUserOpInvalidSignature() public {
        if (skipped) vm.skip(true);
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);

        // Create invalid signatures
        (uint8 v, bytes32 r, bytes32 s) = (28, bytes32(0), bytes32(0));
        bytes memory invalidPreQuantumSig = abi.encodePacked(r, s, v);
        bytes memory invalidPostQuantumSig = hex"000000";
        userOp.signature = abi.encode(invalidPreQuantumSig, postQuantumKey, invalidPostQuantumSig);

        vm.prank(address(entryPoint));
        uint256 validationData = account.validateUserOp(userOp, userOpHash, 0);

        // Check that validation failed (1 = SIG_VALIDATION_FAILED)
        assertEq(validationData, 1, "Invalid signature should fail");
    }

    function testExecute() public {
        if (skipped) vm.skip(true);
        PackedUserOperation memory userOp = _createUserOp();
        bytes32 userOpHash = entryPoint.getUserOpHash(userOp);
        console.log("userOpHash");
        console.logBytes32(userOpHash);

        userOp.signature = _sign(userOpHash);
        console.log("signature length", userOp.signature.length);

        // Create an array with a single UserOperation
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = userOp;

        uint256 before = recipient.balance;

        vm.expectEmit(true, false, false, false, address(entryPoint));
        emit IStakeManager.Deposited(address(account), 0);
        emit IEntryPoint.BeforeExecution();
        emit IEntryPoint.UserOperationEvent(userOpHash, address(account), address(0), 0, true, 0, 0);

        // Call handleOps on the EntryPoint
        uint256 gasStart = gasleft();
        address eoa = makeAddr("eoa");
        vm.prank(eoa, eoa);
        entryPoint.handleOps(ops, payable(recipient));
        uint256 gasUsed = gasStart - gasleft();
        console.log("Gas used:", gasUsed);

        assertGt(recipient.balance, before, "recipient paid");
    }

    function _createUserOp() internal view returns (PackedUserOperation memory) {
        // account.execute(recipient, 0.001 ether, "") : recipient is an EOA
        bytes memory callData = abi.encodeWithSelector(account.execute.selector, recipient, 0.001 ether, "");

        return PackedUserOperation({
            sender: address(account),
            nonce: entryPoint.getNonce(address(account), 0),
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(abi.encodePacked(uint128(16_000_000), uint128(500_000))),
            preVerificationGas: 100000,
            gasFees: bytes32(abi.encodePacked(uint128(1 gwei), uint128(2 gwei))),
            paymasterAndData: "",
            signature: ""
        });
    }
}
