import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { connect } from '@techsologic/secure-channel/client';
import { createChannelServer } from '@techsologic/secure-channel/server';

const encode = data => new TextEncoder().encode(JSON.stringify(data));
const decode = data => JSON.parse(new TextDecoder().decode(data));
const request = encode({ type: 'continue', result: 'tea' });

function example() {
  const signing = ml_dsa65.keygen();
  const scope = { serviceId: 'books.example', purpose: 'catalog' };
  const target = { ...scope, verificationKey: signing.publicKey };
  const records = new Map();
  const used = new Set();
  const calls = [];
  const frames = [];
  const options = {
    identity: { ...scope, async signOffer(bytes) { return ml_dsa65.sign(bytes, signing.secretKey); } },
    state: {
      async protect(bytes) {
        const token = crypto.randomUUID();
        records.set(token, bytes.slice());
        return token;
      },
      async restore(token) { return records.get(token)?.slice() ?? null; },
    },
    replay: {
      async consume(id) {
        if (used.has(id)) return false;
        used.add(id);
        return true;
      },
    },
    application: {
      async onOpen({ channelId }) {
        calls.push(channelId);
        return encode({ type: 'question', request: 'Read what?' });
      },
      async onRequest({ channelId }, payload) {
        calls.push(channelId);
        return encode({ type: 'answer', result: decode(payload).result });
      },
    },
  };
  const server = createChannelServer(options);
  const link = {
    closes: 0,
    async start(signal) {
      const result = await server.start(signal);
      if (!result.ok) throw Error('start');
      return result.value;
    },
    async exchange(frame, signal) {
      frames.push(frame.slice());
      const reply = await server.receive(frame, signal);
      if (!reply.ok) throw Error('exchange');
      return reply.value;
    },
    close() { this.closes++; },
  };
  return { target, server, options, link, calls, frames };
}

async function open(t, setup) {
  const result = await connect(setup.target, setup.link);
  assert.equal(result.ok, true, result.reason);
  const { firstReply, channel } = result.value;
  t.after(() => channel.close());
  assert.deepEqual(decode(firstReply), { type: 'question', request: 'Read what?' });
  return channel;
}

test('signed bootstrap and ordered protected replies keep the same server-assigned ID', async t => {
  const setup = example();
  const channel = await open(t, setup);
  for (let i = 0; i < 2; i++) {
    const reply = await channel.exchange(request);
    assert.equal(reply.ok, true);
    assert.deepEqual(decode(reply.value), { type: 'answer', result: 'tea' });
  }
  const [start, next, last] = setup.frames.map(decode);
  assert.equal(start.u.type, 'PQ_KEY_EXCHANGE');
  assert.equal(typeof start.u.result.cipherText, 'string');
  assert.match(next.e, /^G2:/);
  assert.equal(next.u, undefined);
  assert.notEqual(last.state, next.state);
  assert.equal(new Set(setup.calls).size, 1);
  assert.equal(setup.calls.length, 3);
  channel.close();
  channel.close();
  assert.equal(channel.closed.aborted, true);
  assert.equal(setup.link.closes, 1);
  assert.deepEqual(await channel.exchange(request), { ok: false, reason: 'closed' });
});

test('a different trusted identity stops connection before the application runs', async () => {
  const { target, link, calls } = example();
  const result = await connect({ ...target, verificationKey: ml_dsa65.keygen().publicKey }, link);
  assert.deepEqual(result, { ok: false, reason: 'untrusted-server' });
  assert.equal(calls.length, 0);
  assert.equal(link.closes, 1);
});

test('fresh server instances share a replay store and never dispatch an accepted step twice', async t => {
  const setup = example();
  const channel = await open(t, setup);
  assert.ok((await channel.exchange(request)).ok);
  for (const frame of setup.frames) {
    const result = await createChannelServer(setup.options).receive(frame);
    assert.deepEqual(result, { ok: false, reason: 'rejected' });
  }
  assert.equal(setup.calls.length, 2);
});

test('lost replies leave the operation uncertain and disable retries on that channel', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const forward = setup.link.exchange;
  setup.link.exchange = async function (...args) {
    await forward.apply(this, args);
    throw Error('Disconnected');
  };
  assert.deepEqual(await channel.exchange(request), { ok: false, reason: 'outcome-unknown' });
  assert.equal(channel.closed.aborted, true);
  assert.equal(setup.calls.length, 2);
});

test('a second request is busy and local close suppresses a late response', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const sent = Promise.withResolvers();
  const late = Promise.withResolvers();
  setup.link.exchange = async () => { sent.resolve(); return late.promise; };
  const pending = channel.exchange(request);
  await sent.promise;
  assert.deepEqual(await channel.exchange(request), { ok: false, reason: 'busy' });
  channel.close();
  assert.deepEqual(await pending, { ok: false, reason: 'outcome-unknown' });
  late.resolve(new Uint8Array());
});

test('cancellation retires an opening transport even while its start is pending', async () => {
  const setup = example();
  const controller = new AbortController();
  setup.link.start = () => new Promise(() => {});
  const pending = connect(setup.target, setup.link, controller.signal);
  controller.abort();
  assert.deepEqual(await pending, { ok: false, reason: 'cancelled' });
  assert.equal(setup.link.closes, 1);
});

test('expiry ends a local channel without sending more data', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1000 });
  const setup = example();
  const channel = await open(t, setup);
  t.mock.timers.tick(300001);
  assert.equal(channel.closed.aborted, true);
  assert.deepEqual(await channel.exchange(request), { ok: false, reason: 'expired' });
  assert.equal(setup.frames.length, 1);
});
