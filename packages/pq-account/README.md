# Post-Quantum Account

Implementation of an ERC4337 account enabling post-quantum security.
The account lets us verify two signatures rather than only one.
The goal is to enable post-quantum signatures while keeping the current ECDSA verification.

## How to run
The tests sign through `vm.ffi`: the ML-DSA signatures with the JavaScript signer of ETHDILITHIUM (`lib/ETHDILITHIUM/js`, on `@noble/post-quantum`, needs node), the Falcon signatures with the Python signer of ETHFALCON (`lib/ETHFALCON/pythonref`). Install Foundry, the submodules and both signers with:
```
make install
```
Then, run the tests as follows:
```
make test_opt
```
Note that Falcon key generation in python is a bit slow, and the test file computes it several times.
In order to run tests separately:
```
forge test --match-path test/ZKNOX_ERC4337_account_K1_FALCON.t.sol -vv
forge test --match-path test/ZKNOX_ERC4337_account_K1_MLDSA.t.sol -vv
forge test --match-path test/ZKNOX_ERC4337_account_R1_FALCON.t.sol -vv
forge test --match-path test/ZKNOX_ERC4337_account_R1_MLDSA.t.sol -vv
```
`test/ZKNOX_ERC4337_account_onchain_fixed_contracts.t.sol` runs against the deployed factory of a chain when given `--fork-url` (skipped otherwise).

ETHDILITHIUM is tracked on its `for-audit` branch: the ML-DSA verifiers, the JavaScript signer, the C reference implementation and the NIST test vectors, no Python. Its kernels need the IR pipeline, hence `via_ir = true` in `foundry.toml`.

## Design: the post-quantum key travels with the signature
The account stores the pre-quantum key (20 or 64 bytes) and only **`keccak256` of the post-quantum key material**, 32 bytes. Every user operation signature is
```
userOp.signature = abi.encode(preQuantumSig, postQuantumKey, postQuantumSig)
```
and the account checks `keccak256(postQuantumKey)` against its commitment before handing the key to the verifier. The key is thus fixed at account creation and never chosen by the party being verified, and nothing is written per key beyond 32 bytes.

This is the caller pattern the ML-DSA verifier of ETHDILITHIUM is designed for (`DECISIONS.md`, ADR-007 and ADR-016): `ZKNOX_dilithium44` takes the 21,216-byte expanded key in the calldata of every verification and stores nothing. Storing the key on chain (SSTORE2, as the previous `PKContract` design did) costs about 4.3M gas per account today and about 33M once state creation is repriced (EIP-8037, live on Sepolia since October 2026); carrying it costs about 380k gas of calldata per operation instead.

The post-quantum key material is what the verifier's `setKey` returns for the key given to the factory: the expanded key itself for ML-DSA-44 (`js/utils_mldsa.js`, `to_expanded_encoded_bytes`), and for Falcon the 20-byte address of the SSTORE2 data contract in which `ZKNOX_falcon.setKey` stores the key (given to the factory as `abi.encode(uint256[32])`, `js/utils_falcon.js`). The account emits it in `PostQuantumKeySet(bytes32 keyHash, bytes key)` at creation. The Falcon pointer is a CREATE address of the verifier, so the web app recovers it by walking the verifier's nonces until `keccak256` matches the account's commitment (`resolveFalconKeyPointer`), with no event query.

A userOp signature is about 23.8 kB for ML-DSA-44. This is far below the 128 kB mempool limit but may hit bundler policies; the relayed paths are not concerned.

## Fixed contracts

### Pre-quantum logic contracts
- `ZKNOX_ECDSA.sol`: verifies an ECDSA signature on Ethereum using the precompile `ecrecover`,
- `ERC7913P256Verifier.sol` (from OpenZeppelin):  verifies an ECDSA signature on P256 using the precompile `p256verifiy`.

### Post-quantum logic contracts
- `ZKNOX_dilithium44.sol` (ETHDILITHIUM): verifies a MLDSA (ML-DSA-44) signature, the expanded public key in calldata. It is bound (by code hash) to a Keccak-f[1600] helper contract, deployed once per chain.
- `ZKNOX_falcon.sol`: verifies a FALCON signature.
- `ZKNOX_ethfalcon.sol`: verifies a ETHFALCON signature.

## User contracts
Each user owns a 4337 account contract which contains:
- a `preQuantumPubKey` in `bytes`; it can be an ethereum address (20 bytes) or a P256 point (64 bytes)
- a `postQuantumPubKeyHash`, `keccak256` of the post-quantum key material (see above)
- a `preQuantumLogicContractAddress` referring to one of the two pre-quantum fixed contracts above,
- a `postQuantumLogicContractAddress` referring to one of the post-quantum fixed contracts above,

The factory (`ZKNOX_PQFactory.sol`) takes the full keys: `createAccount(preQuantumPubKey, postQuantumPubKey)`, the latter being the 21,216-byte expanded key for ML-DSA-44.

## Onchain Sepolia Testnets
Because of the high gas amount, we decided to deploy the contracts on both L1 Sepolia and Arbitrum Sepolia.

### Fixed contracts
The signature verifier contract addresses are fixed and deployed once for all. The address of the contracts are provided in the `deployments/deployments.json` file.

The ML-DSA-44 verifier is deployed in two steps (`script/DeployFixedContracts.s.sol`), each recorded in `deployments.json`: `F1600FixedContract` (the Keccak-f[1600] helper, key `f1600`), then `MLDSA44FixedContract` (`ZKNOX_dilithium44`, key `mldsa44`, the one the `MLDSA44_*` factories use; `mldsa` is the former verifier). For instance, on Sepolia:
```
forge script script/DeployFixedContracts.s.sol:F1600FixedContract --rpc-url $RPC --broadcast
forge script script/DeployFixedContracts.s.sol:MLDSA44FixedContract --rpc-url $RPC --broadcast
forge script script/DeployFactories.s.sol:MLDSA44_ECDSAk1_Factory --rpc-url $RPC --broadcast
forge script script/DeployFactories.s.sol:MLDSA44_ECDSAr1_Factory --rpc-url $RPC --broadcast
```
(plus `--private-key`, `--ledger` or `--account` for the sender, and `--verify` if wanted.)

On L1 Sepolia, add `--gas-estimate-multiplier 800` to every deployment: since its fork of 2026-10-05, Sepolia charges about 1,546 gas per byte of deployed code instead of 200 (EIP-8037), while forge's simulation still prices code at 200 gas per byte, so its gas limits are too low and the transactions run out of gas. The 21.6 kB helper and the 22.9 kB verifier each need about 34M gas there (4.7M estimated), a factory about 10.5M (2.2M estimated), an account about 7M. Arbitrum Sepolia and Base Sepolia keep the old price.

### Example of user account
The `mldsa44_k1` factory on L1 Sepolia created [0x447A853AB5d5626865f405141aED118B1394aB31](https://sepolia.etherscan.io/address/0x447A853AB5d5626865f405141aED118B1394aB31) for the test keys of `test/Constants.sol` (`test/ZKNOX_ERC4337_account_onchain_fixed_contracts.t.sol` on a fork). No per-user key contract exists anymore: the account holds the 32-byte commitment and the 21,216-byte key comes with each signature (23,936 bytes of `userOp.signature` with ECDSA-k1).

### Gas cost
Using the current contracts, the gas cost of `handleOps` with one user operation (`testExecute`, Foundry's EVM) is the following:
|Contracts|MLDSA|FALCON|
|-|-|-|
|ECDSA-k1|1.08M|4.10M|
|ECDSA-r1|1.32M|4.34M|
