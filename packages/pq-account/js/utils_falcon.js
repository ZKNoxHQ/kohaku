import { ethers } from 'ethers';
import { nttCompact } from './utils.js';

/**
 * Encode a Falcon-512 public key as `ZKNOX_falcon.setKey` takes it:
 * `abi.encode(uint256[] ntth)`, the 512 coefficients compacted 16 per word
 * into 32 words (1,088 bytes with the offset and length words). This is the
 * `postQuantumPubKey` given to the factory. The verifier stores it in an
 * SSTORE2 data contract and the account commits to the 20-byte pointer it
 * returns: that pointer, not this encoding, is what every userOp signature
 * carries (see resolveFalconKeyPointer).
 */
export function toFalconEncodedBytes(falconPublicKey) {
    if (falconPublicKey.length !== 1025)
        throw new Error("Expected 1025-byte Falcon-512 public key, got " + falconPublicKey.length);

    // 512 coefficients (16-bit big-endian), skipping the 1-byte header
    const coeffs = [];
    for (let i = 0; i < 512; i++) {
        const offset = 1 + i * 2;
        coeffs.push((falconPublicKey[offset] << 8) | falconPublicKey[offset + 1]);
    }

    const packed = nttCompact(coeffs);
    return ethers.AbiCoder.defaultAbiCoder().encode(["uint256[]"], [packed]);
}

/**
 * The 20-byte key material a Falcon account is committed to: the SSTORE2
 * pointer `setKey` deployed at account creation. The pointer is a CREATE
 * address of the verifier, so it is found by walking the verifier's nonces
 * until keccak256(pointer) matches the account's commitment. No event query
 * is needed (public RPCs cap eth_getLogs ranges).
 *
 * @param {ethers.Provider} provider
 * @param {string} verifier       the account's post-quantum verifier (ZKNOX_falcon)
 * @param {string} committedHash  the account's postQuantumPubKeyHash()
 * @returns {Promise<string>} the pointer, as 20 bytes of hex
 */
export async function resolveFalconKeyPointer(provider, verifier, committedHash) {
    const nonce = await provider.getTransactionCount(verifier);
    // contract nonces start at 1 (EIP-161); walk back from the latest key first
    for (let n = nonce - 1; n >= 1; n--) {
        const pointer = ethers.getCreateAddress({ from: verifier, nonce: n });
        if (ethers.keccak256(pointer) === committedHash) return pointer.toLowerCase();
    }
    throw new Error(
        "No key stored by the Falcon verifier " + verifier + " matches the account's commitment " + committedHash
    );
}
