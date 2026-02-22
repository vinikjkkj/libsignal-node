const crypto = require('../build/Release/signal_crypto');
const basepoint = Buffer.alloc(32);
basepoint[0] = 9;

function toBufferView(input) {
    if (Buffer.isBuffer(input)) {
        return input;
    }

    if (ArrayBuffer.isView(input)) {
        return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
    }

    if (input instanceof ArrayBuffer) {
        return Buffer.from(input);
    }

    throw new TypeError('Expected Buffer, TypedArray, or ArrayBuffer');
}

function toArrayBufferExact(buf) {
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

function clampPrivateKey(priv) {
    priv[0]  &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
}

exports.keyPairBuffer = function(privKey) {
    return new Promise((resolve, reject) => {
        const priv = Buffer.from(toBufferView(privKey));
        clampPrivateKey(priv);

        crypto.curve25519_donna(priv, basepoint, (err, pubKey) => {
            if (err) reject(err);
            else resolve({
                pubKey,
                privKey: priv
            });
        });
    });
};

exports.keyPair = function(privKey) {
    return exports.keyPairBuffer(privKey).then(({ pubKey, privKey: clamped }) => ({
        pubKey: toArrayBufferExact(pubKey),
        privKey: toArrayBufferExact(clamped)
    }));
};

exports.sharedSecretBuffer = function(pubKey, privKey) {
    return new Promise((resolve, reject) => {
        const priv = Buffer.from(toBufferView(privKey));
        const pub = toBufferView(pubKey);
        clampPrivateKey(priv);

        crypto.curve25519_donna(priv, pub, (err, result) => {
            if (err) reject(err);
            else resolve(result);
        });
    });
};

exports.sharedSecret = function(pubKey, privKey) {
    return exports.sharedSecretBuffer(pubKey, privKey).then(toArrayBufferExact);
};

exports.signBuffer = function(privKey, message) {
    return new Promise((resolve, reject) => {
        crypto.curve25519_sign(toBufferView(privKey), toBufferView(message), (err, signature) => {
            if (err) reject(err);
            else resolve(signature);
        });
    });
};

exports.sign = function(privKey, message) {
    return exports.signBuffer(privKey, message).then(toArrayBufferExact);
};

exports.verifyBuffer = function(pubKey, message, sig) {
    return new Promise((resolve, reject) => {
        crypto.curve25519_verify(toBufferView(sig), toBufferView(pubKey), toBufferView(message), (err, isValid) => {
            if (err) reject(err);
            else resolve(isValid);
        });
    });
};

exports.verify = function(pubKey, message, sig) {
    return exports.verifyBuffer(pubKey, message, sig);
};
