import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes, createCipheriv, createDecipheriv } from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { acceptCallbackOffer } from '@techsologic/secure-channel/callback-client';
import { createCallbackOffer, finishCallbackExchange } from '@techsologic/secure-channel/callback-server';
import { encryptAction, decryptAction, exportSessionKeyCopy, receiveSessionKey, isSessionKey } from '@techsologic/secure-channel/actions';

const b64 = bytes => Buffer.from(bytes).toString('base64');
const unpack = text => Buffer.from(text, 'base64');
const signing = ml_dsa65.keygen();

function value(result) {
  assert.equal(result.ok, true, result.reason);
  return result.value;
}

function offer() {
  const pair = ml_kem1024.keygen();
  const signature = ml_dsa65.sign(pair.publicKey, signing.secretKey);
  return { request: { pk: b64(pair.publicKey), sig: b64(signature) }, secret: pair.secretKey };
}

test('a raw-key offer establishes a non-extractable key with an independent G2 peer', async () => {
  const { request, secret } = offer();
  const { key, cipherText } = value(await acceptCallbackOffer(request, signing.publicKey));
  assert.equal(key.extractable, false);
  const raw = ml_kem1024.decapsulate(unpack(cipherText), secret);
  const plaintext = JSON.stringify({ type: 'query', nonce: 'one', time: 5, message: 'こんにちは' });
  const packet = await encryptAction(key, plaintext);
  assert.ok(packet.startsWith('G2:'));
  const bytes = unpack(packet.slice(3));
  const reader = createDecipheriv('aes-256-gcm', raw, bytes.subarray(0, 12));
  reader.setAuthTag(bytes.subarray(-16));
  assert.equal(Buffer.concat([reader.update(bytes.subarray(12, -16)), reader.final()]).toString(), plaintext);
  const iv = randomBytes(12);
  const writer = createCipheriv('aes-256-gcm', raw, iv);
  const wire = Buffer.concat([iv, writer.update(plaintext), writer.final(), writer.getAuthTag()]);
  assert.equal(await decryptAction(key, 'G2:' + b64(wire)), plaintext);
  await assert.rejects(decryptAction(key, b64(wire)));
  wire[wire.length - 1] ^= 1;
  await assert.rejects(decryptAction(key, 'G2:' + b64(wire)));
});

test('server signs the exact public key and consumes the pending secret on completion', async () => {
  let borrowed, stored;
  const { offer, pending } = value(await createCallbackOffer({
    sign: async bytes => ml_dsa65.sign(bytes, signing.secretKey),
    store(bytes) { borrowed = bytes; stored = bytes.slice(); return 'handle'; },
  }));
  assert.deepEqual(Object.keys(offer).sort(), ['pk', 'sig']);
  assert.equal(pending, 'handle');
  assert.ok(borrowed.every(b => b === 0));
  const pk = unpack(offer.pk);
  assert.ok(ml_dsa65.verify(unpack(offer.sig), pk, signing.publicKey));
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pk);
  assert.equal(value(finishCallbackExchange(b64(cipherText), stored)), b64(sharedSecret));
  assert.ok(stored.every(b => b === 0));
});

test('a structured clone of the negotiated handle works without exporting a key', async () => {
  const { request, secret } = offer();
  const { key, cipherText } = value(await acceptCallbackOffer(request, signing.publicKey));
  value(finishCallbackExchange(cipherText, secret));
  const clone = structuredClone(key);
  const worker = await receiveSessionKey(clone);
  assert.equal(worker, clone);
  await assert.rejects(exportSessionKeyCopy(worker));
  assert.equal(await decryptAction(worker, await encryptAction(key, 'request')), 'request');
  assert.equal(await decryptAction(key, await encryptAction(worker, 'reply')), 'reply');
});

test('an explicit raw worker copy works with concurrent, independently framed actions', async () => {
  let secret;
  const { offer } = value(await createCallbackOffer({
    sign: bytes => ml_dsa65.sign(bytes, signing.secretKey),
    store(bytes) { secret = bytes.slice(); return 'pending'; },
  }));
  const { key, cipherText } = value(await acceptCallbackOffer(offer, signing.publicKey, 'raw-copy'));
  const copy = await exportSessionKeyCopy(key);
  assert.equal(b64(copy), value(finishCallbackExchange(cipherText, secret)));
  const transferred = structuredClone(copy, { transfer: [copy] });
  assert.equal(copy.byteLength, 0);
  const worker = await receiveSessionKey(transferred);
  assert.equal(isSessionKey(worker), true);
  assert.deepEqual(new Uint8Array(transferred), new Uint8Array(32));
  assert.equal(await decryptAction(key, await encryptAction(worker, 'reply')), 'reply');
  const payloads = ['{"nonce":"a"}', '{"nonce":"b"}', JSON.stringify({ result: 'x'.repeat(1048576) })];
  const packets = await Promise.all(payloads.map(p => encryptAction(key, p)));
  assert.deepEqual(await Promise.all(packets.reverse().map(p => decryptAction(worker, p))), payloads.reverse());
});

test('the callback client requires the pinned identity and the raw-key signature format', async () => {
  const { request } = offer();
  const denied = { ok: false, reason: 'untrusted-server' };
  assert.deepEqual(await acceptCallbackOffer(request, ml_dsa65.keygen().publicKey), denied);
  const transcript = JSON.stringify(['@techsologic/secure-channel/offer/v2', 'books.example', 'catalog', request.pk]);
  const sig = b64(ml_dsa65.sign(new TextEncoder().encode(transcript), signing.secretKey));
  assert.deepEqual(await acceptCallbackOffer({ ...request, sig }, signing.publicKey), denied);
  assert.deepEqual(await acceptCallbackOffer({ ...request, pk: '' }, signing.publicKey), denied);
});

test('failed callbacks release temporary secrets and expose no provider errors', async () => {
  let borrowed;
  const result = await createCallbackOffer({
    sign: bytes => ml_dsa65.sign(bytes, signing.secretKey),
    store(bytes) { borrowed = bytes; throw new Error('offline'); },
  });
  assert.deepEqual(result, { ok: false, reason: 'unavailable' });
  assert.ok(borrowed.every(b => b === 0));
  const { secret } = offer();
  assert.deepEqual(finishCallbackExchange('AQ==', secret), { ok: false, reason: 'rejected' });
  assert.ok(secret.every(b => b === 0));
});
