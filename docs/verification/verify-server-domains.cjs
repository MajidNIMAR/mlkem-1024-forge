'use strict';

// Execute production KEM modules against synthetic keys in an isolated container.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const library = process.env.MAJAX_PROOF_LIB_DIR || '/share/majax/majax-api/server/lib';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'majax-domain-proof-'));
const originalNow = Date.now;
const hour = 60 * 60 * 1000;
const start = Date.now() - 1000;
const definitions = [
  ['messages', 'mlkem.cjs', 'MAJAX_KEM_KEY_FILE'],
  ['voice', 'mlkem.voice.cjs', 'MAJAX_VOICE_KEM_KEY_FILE'],
  ['media', 'mlkem.media.cjs', 'MAJAX_MEDIA_KEM_KEY_FILE'],
  ['identity', 'mlkem.identity.cjs', 'MAJAX_IDENTITY_KEM_KEY_FILE'],
];

const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const sameSecret = (candidates, expected) => candidates.some(
  candidate => candidate.sharedSecret_b64 === expected
);

function canRecover(engine, device, ciphertext, secret) {
  try {
    return sameSecret(engine.decapsulateCandidates(device, ciphertext), secret);
  } catch (error) {
    if (/kem-decapsulate-failed/.test(String(error.message || error))) return false;
    throw error;
  }
}

const material = [];
try {
  process.env.DATA_DIR = root;
  process.env.KEM_MODE = 'MLKEM';
  Date.now = () => start;

  for (const [domain, moduleName, keyEnv] of definitions) {
    const keyFile = path.join(root, `${domain}-at-rest.key`);
    fs.writeFileSync(keyFile, crypto.randomBytes(32).toString('base64'), { mode: 0o600 });
    process.env[keyEnv] = keyFile;
    const moduleFile = path.join(library, moduleName);
    const engine = require(moduleFile);
    const device = `proof-synthetic-${domain}`;
    const first = engine.rotateKeyPair(device, { now: start });
    assert.equal(first.created, true, domain);
    assert.equal(first.record.active.algo, 'ML-KEM-1024', domain);
    const encrypted = engine.encapsulate(device);
    assert.equal(canRecover(engine, device, encrypted.ciphertext_b64,
      encrypted.sharedSecret_b64), true, domain);
    material.push({ domain, moduleFile, engine, device, first, encrypted });
  }

  for (let i = 0; i < material.length; i++) {
    const from = material[i];
    const wrong = material[(i + 1) % material.length];
    assert.equal(canRecover(wrong.engine, wrong.device,
      from.encrypted.ciphertext_b64, from.encrypted.sharedSecret_b64), false,
    `${from.domain} ciphertext with ${wrong.domain} private key`);
  }

  const results = [];
  for (const item of material) {
    const boundary = start + hour;
    const { domain, engine, device, first, encrypted } = item;
    const early = engine.sweepRotations({ catchUp: true, now: boundary - 1 });
    assert.equal(early.rotated, 0, domain);
    const due = engine.sweepRotations({ catchUp: true, now: boundary });
    assert.equal(due.rotated, 1, domain);
    const second = engine.rotateKeyPair(device, { now: boundary });
    assert.notEqual(second.record.active.keyId, first.record.active.keyId, domain);
    assert.equal(second.record.previous.keyId, first.record.active.keyId, domain);
    const expiry = Date.parse(second.record.previous.expiresAt);
    assert.equal(expiry - boundary, hour, domain);
    Date.now = () => expiry - 1;
    assert.equal(canRecover(engine, device, encrypted.ciphertext_b64,
      encrypted.sharedSecret_b64), true, domain);
    const next = engine.sweepRotations({ catchUp: true, now: expiry });
    assert.equal(next.rotated, 1, domain);
    Date.now = () => expiry;
    assert.equal(canRecover(engine, device, encrypted.ciphertext_b64,
      encrypted.sharedSecret_b64), false, domain);
    results.push({
      domain,
      result: 'PASS',
      algorithm: 'ML-KEM-1024',
      module_sha256: sha256(fs.readFileSync(item.moduleFile)),
      first_public_key_sha256: sha256(first.record.active.publicKey),
      rotated_public_key_sha256: sha256(second.record.active.publicKey),
      checks: {
        round_trip: true,
        wrong_domain_cannot_recover_secret: true,
        no_rotation_before_60_minutes: true,
        new_generation_at_60_minutes: true,
        previous_generation_usable_during_grace: true,
        previous_secret_unrecoverable_after_grace: true,
      },
    });
  }
  process.stdout.write(JSON.stringify({ result: 'PASS', data_kind: 'synthetic',
    execution: 'production-server-modules-in-isolated-container',
    rotation_interval_seconds: 3600, previous_generation_grace_seconds: 3600,
    domains: results }) + '\n');
} catch (error) {
  process.stderr.write(`Server domain proof failed: ${String(error.message || error)}\n`);
  process.exitCode = 1;
} finally {
  Date.now = originalNow;
  fs.rmSync(root, { recursive: true, force: true });
}
