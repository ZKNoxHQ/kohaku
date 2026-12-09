import { nttCompact } from './utils.js';

/**
 * Encode a Falcon-512 public key for the on-chain verifier (ZKNOX_falcon):
 * the 512 coefficients compacted 16 per word, the 32 words concatenated
 * (1,024 bytes; the verifier reads the word count as length / 32). This is the
 * `postQuantumPubKey` given to the factory, what the account commits to by
 * keccak256, and the key material every userOp signature carries.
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

    let hex = "0x";
    for (const word of packed) {
        hex += word.toString(16).padStart(64, "0");
    }
    return hex;
}
