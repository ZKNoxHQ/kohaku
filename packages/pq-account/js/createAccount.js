import { ethers } from 'ethers';
import { redirectConsole } from './utils.js';
import { to_expanded_encoded_bytes } from './utils_mldsa.js';
import { toFalconEncodedBytes } from './utils_falcon.js';
import { deriveSeeds } from './pqslip.js';
import * as softEcdsaKeygen from './software-signer/ecdsaKeygen.js';
import * as softMldsaKeygen from './software-signer/mldsaKeygen.js';
import * as softFalconKeygen from './software-signer/falconKeygen.js';
import {
    openTransport,
    getMldsaPublicKey,
    getEcdsaPublicKey,
    setTransportMode,
} from './hardware-signer/ledgerTransport.js';
import { LedgerEthSigner } from './LedgerEthSigner.js';
import { getProvider, getChainHex, disconnectWC } from './walletProvider.js';

// ─── Helpers ────────────────────────────────────────────────────────────

// ─── Main flow ──────────────────────────────────────────────────────────

async function main(mode) {
    const factoryAddress = document.getElementById('factory').textContent.trim();
    if (!factoryAddress || factoryAddress === '\u2014') {
        console.error("No factory address found for this network.");
        return;
    }

    const accountMode = document.getElementById('accountMode')?.value || 'mldsa44_k1';
    const pqAlgo = accountMode.startsWith('falcon') ? 'falcon' : 'mldsa';

    let provider, signer, transport;

    try {
        if (mode === 'ledger') {
            if (pqAlgo === 'falcon') {
                console.error("Falcon is only available in software mode.");
                return;
            }

            const rpcUrl = document.getElementById('rpcUrl')?.value.trim();
            if (!rpcUrl) { console.error("Please enter an RPC URL."); return; }

            provider = new ethers.JsonRpcProvider(rpcUrl);
            await provider.getNetwork();

            console.log("Connecting to the hardware wallet…");
            transport = await openTransport();
            signer = new LedgerEthSigner(transport, provider);
            await signer.getAddress();
        } else {
            const selectedNetwork = 'sepolia'; // the contracts are deployed on Sepolia only
            const { provider: eipProvider, isWalletConnect } = await getProvider(selectedNetwork);

            const expectedChainHex = getChainHex(selectedNetwork);

            await eipProvider.request({ method: 'eth_requestAccounts' });

            if (!isWalletConnect) {
                const currentChain = await eipProvider.request({ method: 'eth_chainId' });
                if (expectedChainHex && currentChain.toLowerCase() !== expectedChainHex.toLowerCase()) {
                    try {
                        await eipProvider.request({
                            method: 'wallet_switchEthereumChain',
                            params: [{ chainId: expectedChainHex }],
                        });
                    } catch (_) {
                        throw new Error("Please switch your wallet to " + selectedNetwork + ".");
                    }
                }
            }

            console.log("Connecting wallet…");
            provider = new ethers.BrowserProvider(eipProvider);
            signer = await provider.getSigner();
        }

        // Get public keys
        let preQuantumPubKey, pqPublicKey;

        console.log("Deriving keys…");
        if (mode === 'ledger') {
            const ecdsaPubkey = await getEcdsaPublicKey(transport, "m/44'/60'/0'/0/0");
            const raw = ecdsaPubkey.subarray(2, 66);
            const hash = ethers.keccak256(raw);
            preQuantumPubKey = ethers.getAddress('0x' + hash.slice(-40));

            // Pre-port ZKNOX exposed GET_MLDSA_SEED (INS 0x14) for host-side seed
            // inspection during account creation. The current app-mldsa firmware
            // removed that INS on principle (the seed must never leave the
            // device), so we jump straight to fetching the public key. The seed
            // is still derived on-device from "m/44'/60'/0'/0/0" via SLIP-0010
            // with personalization "ML-DSA-44 seed" (byte-identical to pqslip.js).
            pqPublicKey = await getMldsaPublicKey(transport, "m/44'/60'/0'/0/0");
            console.log("Hardware PQ pubkey (first 32): " + Array.from(pqPublicKey.slice(0, 32)).map(b => b.toString(16).padStart(2, '0')).join(''));
        } else {
            const mnemonic = document.getElementById('mnemonic').value.trim();
            if (!mnemonic) {
                console.error("Please enter a BIP-39 mnemonic phrase.");
                return;
            }

            const { preQuantumSeed, postQuantumSeed } = deriveSeeds(mnemonic, pqAlgo);
            console.log("Software PQ seed: " + postQuantumSeed);

            preQuantumPubKey = await softEcdsaKeygen.getAddress({ privateKey: preQuantumSeed });

            if (pqAlgo === 'falcon') {
                pqPublicKey = await softFalconKeygen.getPublicKey({ postQuantumSeed });
            } else {
                pqPublicKey = await softMldsaKeygen.getPublicKey({ postQuantumSeed });
            }
            console.log("Software PQ pubkey (first 32): " + Array.from(pqPublicKey.slice(0, 32)).map(b => b.toString(16).padStart(2, '0')).join(''));
        }

        console.log("ECDSA address: " + preQuantumPubKey);

        // Encode keys for the contract
        const postQuantumPubKey = pqAlgo === 'falcon'
            ? toFalconEncodedBytes(pqPublicKey)
            : to_expanded_encoded_bytes(pqPublicKey);

        // Deploy
        console.log("Deploying account…");
        const result = await deployERC4337Account(
            factoryAddress, preQuantumPubKey, postQuantumPubKey, signer
        );

        if (result.success) {
            if (result.alreadyExists) {
                console.log("Account already exists: " + result.address);
            } else {
                console.log("Account created: " + result.address);
            }


            // Show address as the final log so it's visible and copyable
            console.log("Account address: " + result.address);
        } else {
            console.error("Deployment failed" + (result.error ? ": " + result.error : ""));
        }

    } finally {
        if (transport) {
            try { await transport.close(); } catch (_) { }
        }
        await disconnectWC();
    }
}

// ─── UI Setup ───────────────────────────────────────────────────────────

function setup() {
    const deployBtn = document.getElementById('deploy');
    const deployLedgerBtn = document.getElementById('deploy-ledger');
    const output = document.getElementById('output');

    if (!output) { console.error('Missing UI elements'); return; }

    redirectConsole(output);

    console.log('Ready.');

    // ── USB / Bluetooth transport toggle ──
    const transportUsb = document.getElementById('transport-usb');
    const transportBle = document.getElementById('transport-ble');
    if (transportUsb && transportBle) {
        transportUsb.addEventListener('click', () => {
            transportUsb.classList.add('active');
            transportBle.classList.remove('active');
            setTransportMode('usb');
        });
        transportBle.addEventListener('click', () => {
            transportBle.classList.add('active');
            transportUsb.classList.remove('active');
            setTransportMode('ble');
        });
    }

    // Disable the hardware button when Falcon is selected
    const accountModeSelect = document.getElementById('accountMode');
    if (accountModeSelect && deployLedgerBtn) {
        accountModeSelect.addEventListener('change', () => {
            const isFalcon = accountModeSelect.value.startsWith('falcon');
            deployLedgerBtn.disabled = isFalcon;
            deployLedgerBtn.title = isFalcon ? 'Falcon is only available in software mode' : '';
        });
    }

    async function run(mode) {
        const btn = mode === 'ledger' ? deployLedgerBtn : deployBtn;
        if (btn) btn.disabled = true;
        output.innerHTML = '';

        try {
            await main(mode);
        } catch (error) {
            console.error('Error: ' + error.message);
            if (error.code === 'ACTION_REJECTED' || error.code === 4001) {
                console.log("(User rejected the transaction)");
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    if (deployBtn) deployBtn.addEventListener('click', () => run('soft'));
    if (deployLedgerBtn) deployLedgerBtn.addEventListener('click', () => run('ledger'));
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', setup);
} else {
    setup();
}

// ─── Factory ABI & deployment ───────────────────────────────────────────

const ACCOUNT_FACTORY_ABI = [
    "function createAccount(bytes calldata preQuantumPubKey, bytes calldata postQuantumPubKey) external returns (address)",
    "function getAddress(bytes calldata preQuantumPubKey, bytes calldata postQuantumPubKey) external view returns (address payable)",
    "function ENTRY_POINT() external view returns (address)",
    "function PRE_QUANTUM_LOGIC() external view returns (address)",
    "function POST_QUANTUM_LOGIC() external view returns (address)"
];

/**
 * Deploy an ERC-4337 account via the factory contract.
 */
export async function deployERC4337Account(
    factoryAddress,
    preQuantumPubKey,
    postQuantumPubKey,
    signerOrProvider
) {
    try {
        let provider, signer;

        if (typeof signerOrProvider === "string") {
            provider = new ethers.JsonRpcProvider(signerOrProvider);
            if (provider.getSigner) {
                signer = provider.getSigner();
            }

        } else if (signerOrProvider.signTransaction) {
            signer = signerOrProvider;
            provider = signer.provider;

        } else if (signerOrProvider.request) {
            provider = new ethers.BrowserProvider(signerOrProvider);
            signer = await provider.getSigner();

        } else if (signerOrProvider.getNetwork) {
            provider = signerOrProvider;
            signer = await provider.getSigner();

        } else {
            throw new Error(
                "Invalid signer or provider. Please provide window.ethereum, a Signer, a Provider, or an RPC URL string."
            );
        }

        const network = await provider.getNetwork();

        const factoryCode = await provider.getCode(factoryAddress);
        if (factoryCode === '0x') {
            throw new Error("No contract deployed at factory address!");
        }

        const factory = new ethers.Contract(factoryAddress, ACCOUNT_FACTORY_ABI, signer);

        let expectedAddress;
        try {
            const getAddressFn = factory.getFunction("getAddress");
            expectedAddress = await getAddressFn.staticCall(
                preQuantumPubKey,
                postQuantumPubKey
            );
        } catch (error) {
            throw new Error("Cannot calculate account address: " + error.message);
        }

        if (!ethers.isAddress(expectedAddress)) {
            throw new Error("Invalid address returned from getAddress()");
        }

        const code = await provider.getCode(expectedAddress);
        if (code !== '0x') {
            return {
                success: true,
                address: expectedAddress,
                alreadyExists: true
            };
        }

        let estimatedGas;
        try {
            estimatedGas = await factory.createAccount.estimateGas(
                preQuantumPubKey,
                postQuantumPubKey
            );
        } catch (error) {
            estimatedGas = 5000000n;
        }
        const feeData = await provider.getFeeData();

        // Tip floor of 1,000,000 wei; the fee cap is rebuilt on top of the tip (the
        // provider's maxFeePerGas is 2 * baseFee + its own tip estimate, which on
        // Sepolia's near-zero base fee can be below our floor, and a tip above the
        // cap is rejected by the signer: "priorityFee cannot be more than maxFee").
        const minTip = 1_000_000n;
        const maxPriority = (feeData.maxPriorityFeePerGas ?? 0n) > minTip
            ? feeData.maxPriorityFeePerGas
            : minTip;
        const maxFee = (feeData.maxFeePerGas ?? 0n) * 2n + maxPriority;

        console.log("Confirm the transaction in your wallet…");

        const tx = await factory.createAccount(
            preQuantumPubKey,
            postQuantumPubKey,
            {
                gasLimit: estimatedGas * 120n / 100n,
                maxFeePerGas: maxFee,
                maxPriorityFeePerGas: maxPriority,
            }
        );
        const txHash = tx.hash;
        console.log("Mining… " + txHash);

        let receipt = null;
        let attempts = 0;
        const maxAttempts = 60;

        while (!receipt && attempts < maxAttempts) {
            try {
                receipt = await provider.getTransactionReceipt(txHash);
                if (!receipt) {
                    attempts++;
                    await new Promise(resolve => setTimeout(resolve, 5000));
                }
            } catch (error) {
                attempts++;
                await new Promise(resolve => setTimeout(resolve, 5000));
            }
        }

        if (!receipt) {
            console.log("Transaction pending — check explorer for " + txHash);
            return {
                success: false,
                pending: true,
                transactionHash: txHash,
                expectedAddress
            };
        }

        if (receipt.status === 0) {
            return {
                success: false,
                error: "Transaction reverted",
                transactionHash: txHash
            };
        }

        // The account stores only keccak256 of its post-quantum key material (PostQuantumKeySet
        // event); every userOp signature must carry that material (the encoded public key).
        const keySetTopic = ethers.id("PostQuantumKeySet(bytes32,bytes)");
        const keySetLog = receipt.logs.find(l => l.topics[0] === keySetTopic);
        if (keySetLog) {
            const [keyMaterial] = ethers.AbiCoder.defaultAbiCoder().decode(["bytes"], keySetLog.data);
            console.log("Post-quantum key hash (committed): " + keySetLog.topics[1]);
            console.log("Post-quantum key material: " + ethers.dataLength(keyMaterial) + " bytes, carried by every signature");
        }

        return {
            success: true,
            address: expectedAddress,
            transactionHash: txHash,
            blockNumber: receipt.blockNumber,
            gasUsed: receipt.gasUsed.toString(),
        };

    } catch (error) {
        return {
            success: false,
            error: error.message
        };
    }
}
