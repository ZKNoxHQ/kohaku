import { ethers } from 'ethers';
import { shake128, shake256 } from '@noble/hashes/sha3.js';
import { ntt, polyShiftD } from './ntt_mldsa.js';

// ML-DSA-44 public key expansion into the form the on-chain verifier
// (ZKNOX_dilithium44, ETHDILITHIUM `for-audit`) reads: the same bytes as
// `publicKeyToBlob44` of lib/ETHDILITHIUM/js/mldsa44.js.

const N = 256;
const K = 4;
const L = 4;
const RHO_BYTES = 32;
const T1_POLY_BYTES = 320; // 256 coefficients of 10 bits

/** Flat key layout read by the verifier: 20 polynomials of [32][32 words], then tr. */
export const POLY_BYTES44 = 1056;
export const KEY_POLYS44 = 20; // 16 of A plus 4 of t1
export const KEY_BYTES44 = KEY_POLYS44 * POLY_BYTES44 + 96; // 21,216, tr included

function RejectionSamplePoly(rho, i, j, q = 8380417) {
    const seed = new Uint8Array(rho.length + 2);
    seed.set(rho, 0);
    seed[rho.length]     = j;
    seed[rho.length + 1] = i;

    const xof = shake128.create();
    xof.update(seed);

    const r = new Int32Array(N);
    let idx = 0;

    while (idx < N) {
        const buf = new Uint8Array(3 * 64);
        xof.xofInto(buf);

        for (let k = 0; idx < N && k <= buf.length - 3; k += 3) {
            let t = buf[k] | (buf[k + 1] << 8) | (buf[k + 2] << 16);
            t &= 0x7fffff;
            if (t < q) r[idx++] = t;
        }
    }
    return r;
}

/** ExpandA (FIPS 204 Alg. 32): A_hat[i][j] = RejNTTPoly(rho || j || i). */
export function recoverAhat(rho, K, L) {
    const A_hat = [];
    for (let i = 0; i < K; i++) {
        const row = [];
        for (let j = 0; j < L; j++) {
            row.push(RejectionSamplePoly(rho, i, j));
        }
        A_hat.push(row);
    }
    return A_hat;
}

function polyDecode10Bits(bytes) {
    const poly = new Int32Array(N);
    let r = 0n;
    for (let i = 0; i < bytes.length; i++) r |= BigInt(bytes[i]) << BigInt(8 * i);

    const mask = (1 << 10) - 1;
    for (let i = 0; i < 256; i++) {
        poly[i] = Number((r >> BigInt(i * 10)) & BigInt(mask));
    }
    return poly;
}

/**
 * Decode ML-DSA-44 public key into { rho, t1, tr } (pkDecode plus tr = SHAKE256(pk, 64)).
 */
export function decodePublicKey(publicKey) {
    if (publicKey.length !== RHO_BYTES + K * T1_POLY_BYTES)
        throw new Error('Invalid publicKey length');

    const rho = publicKey.slice(0, RHO_BYTES);

    const t1 = [];
    for (let i = 0; i < K; i++) {
        const offset = RHO_BYTES + i * T1_POLY_BYTES;
        t1.push(polyDecode10Bits(publicKey.slice(offset, offset + T1_POLY_BYTES)));
    }

    const tr = shake256(new Uint8Array(publicKey), { dkLen: 64 });
    return { rho, t1, tr };
}

export function compact_module_256(data, m) {
    return data.map(row => row.map(p => compact_poly_256(p, m)));
}

/** Packs 256 coefficients of m bits into 256/m-coefficient words (little end first). */
export function compact_poly_256(coeffs, m) {
    if (m >= 256) throw new Error('m must be less than 256');
    if ((coeffs.length * m) % 256 !== 0)
        throw new Error('Total bits must be divisible by 256');

    const a = Array.from(coeffs, x => {
        if (typeof x === 'bigint') return x;
        if (typeof x === 'number') return BigInt(Math.floor(x));
        throw new Error(`Element ${x} cannot be converted to BigInt`);
    });

    for (const elt of a) {
        if (elt >= (1n << BigInt(m)))
            throw new Error(`Element ${elt} too large for ${m} bits`);
    }

    const n = (a.length * m) / 256;
    const b = new Array(n).fill(0n);

    for (let i = 0; i < a.length; i++) {
        const idx   = Math.floor((i * m) / 256);
        const shift = BigInt((i % (256 / m)) * m);
        b[idx] |= a[i] << shift;
    }
    return b;
}

const word = (v) => BigInt(v).toString(16).padStart(64, '0');

/** One polynomial as the verifier reads it: a length word of 32, then its 32 words. */
function encodePoly(poly) {
    if (poly.length !== 32) throw new Error(`a polynomial is 32 words, got ${poly.length}`);
    return word(32) + poly.map(word).join('');
}

/**
 * The expanded public key as `ZKNOX_dilithium44` takes it (21,216 bytes, hex):
 * A_hat row by row (16 polynomials), then NTT(t1 * 2^d) (4 polynomials), each
 * packed as 32 words of eight 32-bit fields behind a length word of 32, then a
 * length word of 64 and tr. This is the `postQuantumPubKey` given to the
 * factory, what the account commits to by keccak256, and the key material every
 * userOp signature carries.
 */
export function to_expanded_encoded_bytes(publicKey) {
    const { rho, t1, tr } = decodePublicKey(publicKey);

    const aHat = compact_module_256(recoverAhat(rho, K, L), 32);        // [4][4][32 words]
    const t1Ntt = t1.map(p => Array.from(ntt(polyShiftD(p))));          // NTT(t1 * 2^d), FIPS 204 ordering
    const t1Hat = compact_module_256([t1Ntt], 32)[0];                   // [4][32 words]

    const polys = [...aHat.flat(), ...t1Hat];
    if (polys.length !== KEY_POLYS44) throw new Error(`expected 20 polynomials, got ${polys.length}`);

    const body = polys.map(encodePoly).join('') + word(64) + ethers.hexlify(tr).slice(2);
    if (body.length / 2 !== KEY_BYTES44)
        throw new Error(`key is ${body.length / 2} bytes, expected ${KEY_BYTES44}`);
    return '0x' + body;
}
