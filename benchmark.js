const { curve } = require('./index');
const crypto = require('crypto');

function now() { return process.hrtime.bigint(); }
function nsToSec(ns) { return Number(ns) / 1e9; }

async function run() {
  const iters = parseInt(process.argv[2] || '', 10);
  const N = Number.isFinite(iters) && iters > 0 ? iters : 1000;

  const msg = crypto.randomBytes(32);

  {
    const seed = crypto.randomBytes(32);
    const kp = await curve.createKeyPair(seed);
    const kp2 = await curve.generateKeyPair();
    await curve.calculateAgreement(kp2.pubKey, kp.privKey);
    const sig = await curve.calculateSignature(kp.privKey, msg);
    await curve.verifySignature(kp.pubKey, msg, sig, false);
  }

  async function bench(name, fn) {
    const t0 = now();
    for (let i = 0; i < N; i++) {
      await fn(i);
    }
    const dt = now() - t0;
    const secs = nsToSec(dt);
    const ops = N / secs;
    console.log(`${name}: ${N} ops, ${(secs * 1000).toFixed(1)} ms, ${ops.toFixed(0)} ops/s, ${(secs * 1000 / N).toFixed(3)} ms/op`);
  }

  await bench('keygen(createKeyPair)', async () => {
    const seed = crypto.randomBytes(32);
    await curve.createKeyPair(seed);
  });

  const a = await curve.generateKeyPair();
  const b = await curve.generateKeyPair();

  await bench('sharedSecret', async () => {
    await curve.calculateAgreement(b.pubKey, a.privKey);
  });

  await bench('sign', async () => {
    await curve.calculateSignature(a.privKey, msg);
  });

  const sig0 = await curve.calculateSignature(a.privKey, msg);
  await bench('verify', async () => {
    await curve.verifySignature(a.pubKey, msg, sig0, false);
  });
}

run().catch((e) => { console.error(e); process.exit(1); });
