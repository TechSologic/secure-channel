import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encryptAction, decryptAction, isSessionKey, receiveSessionKey, exportSessionKeyCopy } from '@techsologic/secure-channel/actions';

test('transfer preserves callback interoperability and consumes the raw copy', async () => {
  const source = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const copy = await exportSessionKeyCopy(source);
  const key = await receiveSessionKey(copy);
  assert.deepEqual(new Uint8Array(copy), new Uint8Array(32));
  assert.equal(isSessionKey(key), true);
  assert.equal(await receiveSessionKey(key), key);
  assert.equal(await decryptAction(key, await encryptAction(source, 'callback')), 'callback');
  await assert.rejects(exportSessionKeyCopy(key));
  await assert.rejects(receiveSessionKey(source));
  const invalid = new Uint8Array(31).fill(9);
  await assert.rejects(receiveSessionKey(invalid.buffer));
  assert.deepEqual(invalid, new Uint8Array(31));
});
