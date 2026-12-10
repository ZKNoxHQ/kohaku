import { ethers } from 'ethers';
import deployments from './deployments/deployments.json';
import { redirectConsole } from './utils.js';
import { deriveSeeds } from './pqslip.js';
import { signHybridUserOp, setTransportMode } from './hardware-signer/ledgerTransport.js';

import {
    createBaseUserOperation,
    signUserOpHybrid,
    encodeHybridSignature,
    estimateUserOperationGas,
    updateUserOpWithGasEstimates,
    submitUserOperation,
    ENTRY_POINT_ADDRESS
} from './userOperation.js';
import { to_expanded_encoded_bytes } from './utils_mldsa.js';
import { toFalconEncodedBytes, resolveFalconKeyPointer } from './utils_falcon.js';

import * as softMldsa  from './software-signer/mldsaSigner.js';
import * as softFalcon from './software-signer/falconSigner.js';
import * as softEcdsa  from './software-signer/ecdsaSigner.js';
import * as hwMldsa    from './hardware-signer/mldsaSigner.js';
import * as hwEcdsa    from './hardware-signer/ecdsaSigner.js';

/**
 * Return the correct { pq, ecdsa } signer pair.
 */
function getSigners(mode, pqAlgo) {
    if (mode === 'ledger') return { pq: hwMldsa, ecdsa: hwEcdsa };
    return {
        pq:    pqAlgo === 'falcon' ? softFalcon : softMldsa,
        ecdsa: softEcdsa,
    };
}

/**
 * Dummy PQ signature length for gas estimation.
 * ML-DSA-44 = 2420 B, Falcon-512 ≈ 1064 B.
 */
function pqDummySigLen(pqAlgo) {
    return pqAlgo === 'falcon' ? 1064 : 2420;
}

/**
 * Build a dummy hybrid signature for gas estimation: dummy signatures, but the
 * real key material, so that the calldata the bundler meters is the real one.
 */
export function getDummySignature(pqAlgo = 'mldsa', pqKey) {
    const dummyEcdsa = ethers.hexlify(new Uint8Array(65).fill(0xff));
    const dummyPq    = ethers.hexlify(new Uint8Array(pqDummySigLen(pqAlgo)).fill(0xff));
    return encodeHybridSignature(dummyEcdsa, pqKey, dummyPq);
}

/**
 * The post-quantum public key as the factory takes it (`setKey` input): the
 * expanded key for ML-DSA-44, abi.encode(uint256[32]) for Falcon.
 */
async function getPostQuantumPubKey(pq, pqAlgo) {
    const publicKey = await pq.getPublicKey();
    return pqAlgo === 'falcon' ? toFalconEncodedBytes(publicKey) : to_expanded_encoded_bytes(publicKey);
}

const ACCOUNT_KEY_ABI = [
    "function postQuantumPubKeyHash() view returns (bytes32)",
    "function postQuantumLogicContractAddress() view returns (address)",
];

/**
 * The post-quantum key material the account is committed to, what every
 * signature carries (`setKey` output, see PostQuantumKeySet): the key itself
 * for ML-DSA-44, the 20-byte SSTORE2 pointer for Falcon. Checked against the
 * account's commitment either way.
 */
async function getPostQuantumKeyMaterial(provider, accountAddress, pqAlgo, postQuantumPubKey) {
    const account = new ethers.Contract(accountAddress, ACCOUNT_KEY_ABI, provider);
    const committedHash = await account.postQuantumPubKeyHash();

    let material = postQuantumPubKey;
    if (pqAlgo === 'falcon') {
        const verifier = await account.postQuantumLogicContractAddress();
        material = await resolveFalconKeyPointer(provider, verifier, committedHash);
    }
    if (ethers.keccak256(material) !== committedHash) {
        throw new Error("The account's post-quantum commitment does not match these keys (" + committedHash + ").");
    }
    return material;
}

/** Factory in deployments.json for each pqAlgo (the send page offers the K1 accounts). */
const FACTORY_NAME = {
    mldsa:  'mldsa44_k1',
    falcon: 'falcon_k1',
};

const FACTORY_ABI = [
    "function getAddress(bytes calldata preQuantumPubKey, bytes calldata postQuantumPubKey) external view returns (address payable)",
];

/** The factory address recorded for this chain and algorithm. */
function factoryAddressFor(chainId, pqAlgo) {
    const net = Object.values(deployments).find(n => n.chainId !== undefined && BigInt(n.chainId) === chainId);
    const factory = net?.accounts?.[FACTORY_NAME[pqAlgo]];
    if (!factory) {
        throw new Error('No ' + FACTORY_NAME[pqAlgo] + ' factory recorded for chain ' + chainId + '.');
    }
    return factory.address;
}

/**
 * The account address, as the factory derives it from the two public keys
 * (CREATE2, so the same keys always give the same address). The account must
 * already exist: this page does not deploy, see create-account.html.
 */
async function deriveAccountAddress(provider, chainId, pqAlgo, preQuantumPubKey, pqKey) {
    const factoryAddress = factoryAddressFor(chainId, pqAlgo);
    const factory = new ethers.Contract(factoryAddress, FACTORY_ABI, provider);
    const accountAddress = await factory.getAddress(preQuantumPubKey, pqKey);

    if (await provider.getCode(accountAddress) === '0x') {
        throw new Error(
            'No account at ' + accountAddress + ' for these keys with the ' + FACTORY_NAME[pqAlgo] +
            ' factory (' + factoryAddress + '). Create it first, or check the mode and mnemonic.'
        );
    }
    return accountAddress;
}

// ─── Main flow ──────────────────────────────────────────────────────────

export async function sendERC4337Transaction(
    targetAddress, value, callData,
    preQuantumSeed, signingMode, postQuantumSeed,
    provider, bundlerUrl, pqAlgo = 'mldsa'
) {
    const { pq, ecdsa } = getSigners(signingMode, pqAlgo);

    try {
        const network = await provider.getNetwork();

        console.log("Initialising signers…");

        if (signingMode === 'ledger') {
            await ecdsa.init();
            hwMldsa.setTransport(ecdsa.getTransport());
            await pq.init();
        } else {
            await ecdsa.init({ privateKey: preQuantumSeed });
            await pq.init({ postQuantumSeed });
        }

        // The account is a function of the two public keys: no need to ask for its address
        const preQuantumPubKey = ethers.getAddress(ecdsa.getAddress());
        const postQuantumPubKey = await getPostQuantumPubKey(pq, pqAlgo);
        const accountAddress = await deriveAccountAddress(provider, network.chainId, pqAlgo, preQuantumPubKey, postQuantumPubKey);
        console.log("Account: " + accountAddress + " (ECDSA " + preQuantumPubKey + ")");

        // The key material every signature carries (the account only stores its hash)
        const pqKey = await getPostQuantumKeyMaterial(provider, accountAddress, pqAlgo, postQuantumPubKey);
        console.log("- Post-quantum key material: " + ethers.dataLength(pqKey) + " bytes, hash " + ethers.keccak256(pqKey));

        // 1. Create base UserOp
        let userOp = await createBaseUserOperation(
            accountAddress, targetAddress, value, callData, provider, bundlerUrl, pqAlgo
        );

        // 2. Dummy signature for gas estimation
        userOp.signature = getDummySignature(pqAlgo, pqKey);

        // 3. Estimate gas
        const gasEstimates = await estimateUserOperationGas(userOp, bundlerUrl, pqAlgo);

        // 4. Update gas limits
        userOp = updateUserOpWithGasEstimates(userOp, gasEstimates);

        // 5. Real sign
        if (signingMode === 'ledger') {
            const result = await signHybridUserOp(
                ecdsa.getTransport(),
                "m/44'/60'/0'/0/0",
                userOp,
                ENTRY_POINT_ADDRESS,
                network.chainId
            );
            const ecdsaSig = ethers.concat([
                result.ecdsaR,
                result.ecdsaS,
                ethers.toBeHex(result.ecdsaV + 27, 1),
            ]);
            userOp.signature = encodeHybridSignature(ecdsaSig, pqKey, result.mldsaSignature);
        } else {
            userOp.signature = await signUserOpHybrid(
                userOp, ENTRY_POINT_ADDRESS, network.chainId, ecdsa, pq, pqKey
            );
        }
        console.log("Signature ready.");

        // Submit or preview
        if (!bundlerUrl || bundlerUrl.trim() === '' || bundlerUrl.includes('example.com')) {
            console.log("UserOp signed — no bundler URL configured.");
            return { success: true, accountAddress, userOp, message: "UserOperation created and signed (bundler needed)" };
        }

        try {
            console.log("Submitting to bundler…");
            const userOpHash = await submitUserOperation(userOp, bundlerUrl, ENTRY_POINT_ADDRESS);
            console.log("Mining… " + userOpHash);

            const receipt = await waitForUserOperationReceipt(userOpHash, bundlerUrl);
            if (receipt) {
                const txHash = receipt.receipt?.transactionHash;
                if (receipt.success === false) {
                    console.error("Transaction reverted" + (txHash ? ": " + txHash : ""));
                } else {
                    console.log("Transaction mined: " + (txHash || userOpHash));
                }
            } else {
                console.log("Timed out — transaction may still be pending.");
            }

            return { success: true, accountAddress, userOpHash, receipt };
        } catch (error) {
            console.error("Bundler error: " + error.message);
            return { success: false, accountAddress, error: error.message, userOp };
        }

    } catch (error) {
        console.error("Transaction failed: " + error.message);
        return { success: false, error: error.message };
    } finally {
        await pq.cleanup();
        await ecdsa.cleanup();
    }
}

// ─── UI Setup ───────────────────────────────────────────────────────────

/** Bundler key for the public Sepolia demo (was a field in the top bar). */
const PIMLICO_API_KEY = 'pim_i3rJWDhHAhvqmPgaA3DsUo';

function setup() {
    const sendBtn       = document.getElementById('sendTx');
    const sendLedgerBtn = document.getElementById('sendTxLedger');
    const output        = document.getElementById('output');

    if (!output) { console.error('Missing UI elements'); return; }

    redirectConsole(output);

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

    console.log('Ready.');

    async function run(mode) {
        const btn = mode === 'ledger' ? sendLedgerBtn : sendBtn;
        if (btn) btn.disabled = true;
        output.innerHTML = '';

        try {
            const rpcUrl = document.getElementById('rpcUrl')?.value.trim();
            if (!rpcUrl) { console.error('Please enter an RPC URL.'); return; }

            console.log('Connecting…');
            console.log('RPC URL:', rpcUrl);
            const provider = new ethers.JsonRpcProvider(rpcUrl);
            const network = await provider.getNetwork();
            console.log('Chain ID:', network.chainId.toString());

            const pqAlgo = document.getElementById('pqAlgo')?.value || 'mldsa';

            let preQuantumSeed = '';
            let postQuantumSeed = '';

            if (mode !== 'ledger') {
                const mnemonic = document.getElementById('mnemonic').value.trim();
                if (!mnemonic) { console.error('Please enter a BIP-39 mnemonic phrase.'); return; }
                const derived = deriveSeeds(mnemonic, pqAlgo);
                preQuantumSeed = derived.preQuantumSeed;
                postQuantumSeed = derived.postQuantumSeed;
            }
            let   targetAddress   = document.getElementById('targetAddress').value.trim();
            const valueEth        = document.getElementById('value').value.trim();

            // Resolve ENS name (via mainnet) if the target isn't a hex address
            if (targetAddress && !targetAddress.startsWith('0x')) {
                console.log('Resolving ENS name: ' + targetAddress);
                const resolved = await resolveEnsName(
                    targetAddress,
                    network.chainId === 1n ? provider : null
                );
                if (!resolved) {
                    console.error('Could not resolve ENS name: ' + targetAddress);
                    return;
                }
                targetAddress = resolved;
                console.log('Resolved to: ' + targetAddress);
            }
            const callData        = document.getElementById('callData').value.trim();

            const bundlerUrl = 'https://api.pimlico.io/v2/' + network.chainId + '/rpc?apikey=' + PIMLICO_API_KEY;

            await sendERC4337Transaction(
                targetAddress, ethers.parseEther(valueEth), callData,
                preQuantumSeed, mode, postQuantumSeed,
                provider, bundlerUrl, pqAlgo
            );
        } catch (error) {
            console.error('Error: ' + error.message);
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    if (sendBtn)       sendBtn.addEventListener('click', () => run('soft'));
    if (sendLedgerBtn) sendLedgerBtn.addEventListener('click', () => run('ledger'));
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', setup);
} else {
    setup();
}

// ─── Helpers ────────────────────────────────────────────────────────────

/**
 * Public mainnet RPCs that answer CORS preflights, so ENS lookups work from
 * the browser. Tried in order; llamarpc is deliberately absent (no
 * Access-Control-Allow-Origin on OPTIONS).
 */
const ENS_RPC_URLS = [
    'https://ethereum-rpc.publicnode.com',
    'https://eth.drpc.org',
    'https://eth.merkle.io',
];

/**
 * Resolve an ENS name on mainnet, falling back across several public RPCs.
 * Pass `mainnetProvider` when the user's own RPC already points at chain 1.
 * Returns null if the name resolves nowhere.
 */
async function resolveEnsName(name, mainnetProvider = null) {
    const providers = [];
    if (mainnetProvider) providers.push(mainnetProvider);
    for (const url of ENS_RPC_URLS) {
        // staticNetwork: skip the eth_chainId round-trip, we know it is mainnet.
        providers.push(new ethers.JsonRpcProvider(url, 1, { staticNetwork: true }));
    }

    for (const p of providers) {
        try {
            const resolved = await p.resolveName(name);
            if (resolved) return resolved;
        } catch (e) {
            console.log('ENS lookup failed on one RPC, trying next: ' + e.message);
        }
    }
    return null;
}

/**
 * Poll the bundler for a UserOperation receipt until it is mined.
 */
async function waitForUserOperationReceipt(
    userOpHash, bundlerUrl, timeoutMs = 120_000, intervalMs = 3_000
) {
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
        try {
            const response = await fetch(bundlerUrl, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    jsonrpc: '2.0', id: 1,
                    method: 'eth_getUserOperationReceipt',
                    params: [userOpHash]
                })
            });
            const result = await response.json();
            if (result.result) return result.result;
        } catch (_) { /* network hiccup — keep polling */ }

        await new Promise(resolve => setTimeout(resolve, intervalMs));
    }
    return null;
}
