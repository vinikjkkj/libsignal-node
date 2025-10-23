const sodium = require('libsodium-wrappers-sumo')

function to32ByteBuffer(input) {
    const buf = Buffer.from(input)
    if (buf.length !== 32) {
        throw new Error('Invalid key length, expected 32 bytes')
    }
    return buf
}

function concatArrays(...arrays) {
    let total = 0
    for (const a of arrays) total += a.length
    const out = new Uint8Array(total)
    let off = 0
    for (const a of arrays) {
        out.set(a, off)
        off += a.length
    }
    return out
}

function clamp32(input) {
    const b = Buffer.from(input)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return b
}

function leBytesToBigInt(bytes) {
    let x = 0n
    for (let i = 0; i < bytes.length; i++) {
        x += BigInt(bytes[i]) << (BigInt(i) * 8n)
    }
    return x
}

function bigIntToLE32(x) {
    const out = new Uint8Array(32)
    let v = x
    for (let i = 0; i < 32; i++) {
        out[i] = Number(v & 0xffn)
        v >>= 8n
    }
    return out
}

const P = (1n << 255n) - 19n
const L = (1n << 252n) + 27742317777372353535851937790883648493n

function modP(a) {
    let r = a % P
    if (r < 0) r += P
    return r
}

function modPow(base, exp, mod) {
    let b = modP(base)
    let e = exp
    let r = 1n
    while (e > 0n) {
        if (e & 1n) r = (r * b) % mod
        b = (b * b) % mod
        e >>= 1n
    }
    return r
}

function modInvP(a) {
    return modPow(modP(a), P - 2n, P)
}

function convertMontToEdwardsCompressed(uBytes) {
    const u = leBytesToBigInt(uBytes)
    const y = modP((u - 1n) * modInvP(u + 1n))
    const yLE = bigIntToLE32(y)
    yLE[31] &= 0x7f
    return yLE
}

exports.keyPair = async function (privKey) {
    await sodium.ready
    const privRaw = to32ByteBuffer(privKey)
    const privClamped = clamp32(privRaw)
    const pubRaw = sodium.crypto_scalarmult_base(new Uint8Array(privClamped))
    return {
        pubKey: Uint8Array.from(pubRaw).buffer,
        privKey: Uint8Array.from(privClamped).buffer
    }
}

exports.sharedSecret = async function (pubKey, privKey) {
    await sodium.ready
    const privRaw = clamp32(to32ByteBuffer(privKey))
    const pubRaw = to32ByteBuffer(pubKey)
    const secret = sodium.crypto_scalarmult(new Uint8Array(privRaw), new Uint8Array(pubRaw))
    return Uint8Array.from(secret).buffer
}

exports.sign = async function (privKey, message) {
    await sodium.ready
    const k = new Uint8Array(to32ByteBuffer(privKey))
    const msg = new Uint8Array(Buffer.from(message))

    const k64 = new Uint8Array(64)
    k64.set(k)
    const kRed = sodium.crypto_core_ed25519_scalar_reduce(k64)

    const E = sodium.crypto_scalarmult_ed25519_base_noclamp(kRed)
    const signBit = (E[31] >>> 7) & 1
    const A = Uint8Array.from(E)
    A[31] &= 0x7f

    const zeros = new Uint8Array(32)
    const a = signBit ? sodium.crypto_core_ed25519_scalar_sub(zeros, kRed) : kRed

    const prefix1 = new Uint8Array(32)
    prefix1.fill(0xff)
    prefix1[0] = 0xfe
    const rH = sodium.crypto_hash_sha512(concatArrays(prefix1, a, msg))
    const r = sodium.crypto_core_ed25519_scalar_reduce(rH)

    const R = sodium.crypto_scalarmult_ed25519_base_noclamp(r)
    const hH = sodium.crypto_hash_sha512(concatArrays(R, A, msg))
    const h = sodium.crypto_core_ed25519_scalar_reduce(hH)

    const ha = sodium.crypto_core_ed25519_scalar_mul(h, a)
    const s = sodium.crypto_core_ed25519_scalar_add(r, ha)

    const sig = new Uint8Array(64)
    sig.set(R, 0)
    sig.set(s, 32)
    return sig.buffer
}

exports.verify = async function (pubKey, message, sig) {
    await sodium.ready
    const u = new Uint8Array(to32ByteBuffer(pubKey))
    const msg = new Uint8Array(Buffer.from(message))
    const signature = new Uint8Array(Buffer.from(sig))
    if (signature.length !== 64) return false
    const R = signature.slice(0, 32)
    const s = signature.slice(32, 64)

    const A = convertMontToEdwardsCompressed(u)
    if (!sodium.crypto_core_ed25519_is_valid_point(A)) return false

    const hH = sodium.crypto_hash_sha512(concatArrays(R, A, msg))
    const h = sodium.crypto_core_ed25519_scalar_reduce(hH)

    const sB = sodium.crypto_scalarmult_ed25519_base_noclamp(s)
    const hA = sodium.crypto_scalarmult_ed25519_noclamp(h, A)
    const Rcheck = sodium.crypto_core_ed25519_sub(sB, hA)

    return !!sodium.memcmp(Rcheck, R)
}
