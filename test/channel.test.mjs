import { test } from 'node:test';
import { Worker } from 'node:worker_threads';
import { once } from 'node:events';
import assert from 'node:assert/strict';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { connect } from '@techsologic/secure-channel/client';
import { createChannelServer } from '@techsologic/secure-channel/server';
import { connectWorker, exposeWorker } from '@techsologic/secure-channel/worker';

const encode = data => new TextEncoder().encode(JSON.stringify(data));
const decode = data => JSON.parse(new TextDecoder().decode(data));
const request = encode({ type: 'continue', result: 'tea' });

function example(expiry = 'fixed', maxRequestAgeSeconds = 60) {
  const signing = ml_dsa65.keygen();
  const scope = { serviceId: 'books.example', purpose: 'catalog' };
  const target = { ...scope, expiry, verificationKey: signing.publicKey };
  const records = new Map();
  const used = new Set();
  const calls = [];
  const frames = [];
  const options = {
    expiry, maxRequestAgeSeconds,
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
  assert.deepEqual(start.u.request, {});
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

for (const [field, value] of [['purpose', 'admin'], ['serviceId', 'other.example']]) {
  test('a shared signing key cannot authenticate a different ' + field, async () => {
    const { target, link, calls, frames } = example();
    const result = await connect({ ...target, [field]: value }, link);
    if (result.ok) result.value.channel.close();
    assert.deepEqual(result, { ok: false, reason: 'untrusted-server' });
    assert.equal(frames.length, 0);
    assert.equal(calls.length, 0);
    assert.equal(link.closes, 1);
  });
}

test('a valid legacy signature over the key alone cannot open a channel', async () => {
  const { target, link, options, calls, frames } = example();
  const start = link.start;
  link.start = async signal => {
    const frame = decode(await start(signal));
    const offer = frame.u.request;
    const signature = await options.identity.signOffer(Buffer.from(offer.pk, 'base64'), signal);
    offer.sig = Buffer.from(signature).toString('base64');
    return encode(frame);
  };
  const result = await connect(target, link);
  if (result.ok) result.value.channel.close();
  assert.deepEqual(result, { ok: false, reason: 'untrusted-server' });
  assert.equal(frames.length, 0);
  assert.equal(calls.length, 0);
});

test('the v2 offer transcript matches the documented wire format', async () => {
  const { server, target } = example();
  const { pk, sig } = decode((await server.start()).value).u.request;
  const message = encode(['@techsologic/secure-channel/offer/v2', 'books.example', 'catalog', pk]);
  assert.ok(ml_dsa65.verify(Buffer.from(sig, 'base64'), message, target.verificationKey));
});

test('the trusted scope on each peer is fixed before transport starts', async t => {
  const setup = example();
  const start = setup.link.start;
  setup.link.start = signal => {
    setup.target.purpose = 'admin';
    setup.options.identity.serviceId = 'other.example';
    return start(signal);
  };
  await open(t, setup);
});

test('legacy opening state cannot resume under the new protocol', async () => {
  const { target, options, link, calls } = example();
  const { restore } = options.state;
  options.state.restore = async token => {
    const state = decode(await restore(token));
    state.scope = JSON.stringify([target.serviceId, target.purpose]);
    return encode(state);
  };
  const result = await connect(target, link);
  if (result.ok) result.value.channel.close();
  assert.deepEqual(result, { ok: false, reason: 'outcome-unknown' });
  assert.equal(calls.length, 0);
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

test('an idle continuation cannot move to a longer request age and replay an old action', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_800_000_000_000 });
  const setup = example('idle', 60);
  const claims = new Map();
  setup.options.replay.consume = async (id, expires) => {
    if ((claims.get(id) ?? 0) > Date.now()) return false;
    claims.set(id, expires);
    return true;
  };
  const longerAge = createChannelServer({ ...setup.options, maxRequestAgeSeconds: 330 });
  const forward = setup.link.exchange.bind(setup.link);
  let nextToken;
  setup.link.exchange = async (frame, signal) => {
    const reply = await forward(frame, signal);
    if (decode(frame).e) nextToken = decode(reply).state;
    return reply;
  };
  const channel = await open(t, setup);
  t.mock.timers.tick(250_000);
  assert.ok((await channel.exchange(request)).ok);
  assert.equal(setup.calls.length, 2);
  const oldAction = decode(setup.frames.at(-1)).e;
  assert.ok(oldAction && nextToken);
  t.mock.timers.tick(62_000);
  const replay = encode({ state: nextToken, e: oldAction });
  assert.deepEqual(await setup.server.receive(replay), { ok: false, reason: 'rejected' });
  assert.deepEqual(await longerAge.receive(replay), { ok: false, reason: 'rejected' });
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
  assert.equal(channel.closed.reason, 'outcome-unknown');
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
  assert.equal(channel.closed.reason, 'outcome-unknown');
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

for (const reason of ['closed', 'expired', 'cancelled']) {
  test(reason + ' while sealing a request is reported before dispatch', async t => {
    t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_800_000_000_000 });
    const setup = example();
    const channel = await open(t, setup);
    const caller = new AbortController();
    const pending = channel.exchange(request, caller.signal);
    if (reason === 'closed') channel.close();
    if (reason === 'expired') t.mock.timers.tick(300001);
    if (reason === 'cancelled') caller.abort();
    assert.deepEqual(await pending, { ok: false, reason });
    assert.equal(channel.closed.reason, reason);
    assert.equal(setup.frames.length, 1);
    assert.equal(setup.link.closes, 1);
  });
}

test('request budget includes UTF-8 state, JSON escaping and the encrypted action', async t => {
  // Make each restored token longer while retaining the fixture's opaque lookup.
  const setup = example();
  const { protect, restore } = setup.options.state;
  const suffix = 'é"'.repeat(32000);
  setup.options.state.protect = async (...args) => await protect(...args) + suffix;
  setup.options.state.restore = token => restore(token.slice(0, -suffix.length));
  const channel = await open(t, setup);
  const sized = n => encode({ type: 'continue', result: 'tea', padding: 'x'.repeat(n) });
  assert.ok((await channel.exchange(sized(90000))).ok);
  assert.deepEqual(await channel.exchange(sized(110000)), { ok: false, reason: 'rejected' });
  assert.equal(setup.frames.length, 2);
});

test('oversize requests stop before state restoration, including a large opening answer', async () => {
  const setup = example();
  let restores = 0;
  setup.options.state.restore = async () => { restores++; return null; };
  const envelope = { state: 'token', u: { type: 'PQ_KEY_EXCHANGE' }, padding: '' };
  const padding = 256 * 1024 - encode(envelope).length;
  for (const size of [padding, padding + 1]) {
    await setup.server.receive(encode({ ...envelope, padding: 'x'.repeat(size) }));
  }
  assert.equal(restores, 1);
});

test('an oversized opening request never reaches transport.exchange', async () => {
  const setup = example();
  setup.options.state.protect = async () => 'é'.repeat(140000);
  const result = await connect(setup.target, setup.link);
  assert.deepEqual(result, { ok: false, reason: 'rejected' });
  assert.equal(setup.frames.length, 0);
});

for (const literal of ['9007199254740993', '-9007199254740993', '1e400']) {
  test('reject unsupported nested JSON number ' + literal + ' before dispatch', async t => {
    const setup = example();
    const channel = await open(t, setup);
    const raw = new TextEncoder().encode('{"type":"continue","result":[' + literal + ']}');
    assert.deepEqual(await channel.exchange(raw), { ok: false, reason: 'rejected' });
    assert.equal(setup.frames.length, 1);
  });
}

test('preserve safe numbers, fractions and exact string identifiers', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const result = [Number.MAX_SAFE_INTEGER, -1.25, '9007199254740993', '1e400'];
  const reply = await channel.exchange(encode({ type: 'continue', result }));
  assert.deepEqual(decode(reply.value).result, result);
});

test('the encoded request limit applies after adding nonce, time and GCM overhead', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const setup = example();
  const channel = await open(t, setup);
  const action = { type: 'continue', padding: '', result: 'tea' };
  const overhead = encode({ ...action, nonce: crypto.randomUUID(), time: 1_800_000_000 }).length;
  const sized = length => encode({ ...action, padding: 'x'.repeat(length - overhead) });
  assert.ok((await channel.exchange(sized(147425))).ok);
  assert.equal(decode(setup.frames.at(-1)).e.length, 196607);
  assert.deepEqual(await channel.exchange(sized(147426)), { ok: false, reason: 'rejected' });
  assert.equal(setup.frames.length, 2);
});

test('the action type limit counts characters and allows the exact boundary', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const message = size => encode({ type: 'a'.repeat(size), result: 'tea' });
  assert.ok((await channel.exchange(message(128))).ok);
  assert.deepEqual(await channel.exchange(message(129)), { ok: false, reason: 'rejected' });
  assert.equal(setup.frames.length, 2);
});

test('the server never returns a continuation too large for the next request', async () => {
  const setup = example();
  setup.options.state.protect = async () => 's'.repeat(192 * 1024 + 1);
  assert.equal((await setup.server.start()).reason, 'unavailable');
});

test('a large protected reply does not inherit the inbound encrypted field limit', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const response = encode({ type: 'list', data: 'x'.repeat(200 * 1024) });
  setup.options.application.onRequest = async () => response;
  const result = await channel.exchange(request);
  assert.ok(result.ok);
  assert.deepEqual(result.value, response);
});

test('idle expiry renews after a verified reply on both peers and stops after inactivity', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_800_000_000_000 });
  const setup = example('idle');
  const channel = await open(t, setup);
  t.mock.timers.tick(240000);
  assert.ok((await channel.exchange(request)).ok);
  t.mock.timers.tick(240000);
  assert.ok((await channel.exchange(request)).ok);
  t.mock.timers.tick(300001);
  assert.equal(channel.closed.aborted, true);
  assert.deepEqual(await channel.exchange(request), { ok: false, reason: 'expired' });
});

test('fixed expiry stays absolute even after a recent exchange', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_800_000_000_000 });
  const setup = example();
  const channel = await open(t, setup);
  t.mock.timers.tick(240000);
  assert.ok((await channel.exchange(request)).ok);
  t.mock.timers.tick(60001);
  assert.equal(channel.closed.aborted, true);
});

test('server enforces configured past age and fixed future allowance in seconds', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  for (const [maxAge, offset, accepted] of [
    [60, -61, false], [60, -60, true], [330, -330, true], [330, -331, false],
    [330, 30, true], [330, 31, false],
  ]) {
    const setup = example('idle', maxAge);
    const forward = setup.link.exchange.bind(setup.link);
    setup.link.exchange = (frame, signal) => {
      const dto = decode(frame);
      dto.u.time += offset;
      return forward(encode(dto), signal);
    };
    const result = await connect(setup.target, setup.link);
    if (result.ok) result.value.channel.close();
    assert.equal(result.ok, accepted);
    assert.equal(setup.calls.length, Number(accepted));
  }
  for (const age of [0, -1, 331, 1.5, Infinity]) {
    assert.throws(() => example('fixed', age), RangeError);
  }
});

test('an unrepresentable application reply cannot become a successful response', async t => {
  const setup = example();
  const channel = await open(t, setup);
  setup.options.application.onRequest = async () =>
    new TextEncoder().encode('{"type":"answer","result":{"id":9007199254740993}}');
  assert.deepEqual(await channel.exchange(request), { ok: false, reason: 'outcome-unknown' });
  assert.equal(channel.closed.reason, 'outcome-unknown');
  assert.equal(setup.frames.length, 2);
});

test('expiry while waiting for a dispatched request keeps its outcome uncertain', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1_800_000_000_000 });
  const setup = example();
  const channel = await open(t, setup);
  const sent = Promise.withResolvers();
  setup.link.exchange = async () => { sent.resolve(); return new Promise(() => {}); };
  const pending = channel.exchange(request);
  await sent.promise;
  t.mock.timers.tick(300001);
  assert.deepEqual(await pending, { ok: false, reason: 'outcome-unknown' });
  assert.equal(channel.closed.reason, 'outcome-unknown');
  assert.equal(setup.link.closes, 1);
});

test('application state is isolated, copied, carried forward and cleared at the handler boundary', async t => {
  const setup = example();
  const seen = [];
  let expired;
  setup.options.application.onOpen = async ({ state }) => {
    assert.equal(state.read(), null);
    assert.throws(() => state.replace(new Uint8Array(16385)), RangeError);
    assert.throws(() => state.replace(new Uint8Array()), RangeError);
    const data = encode({ page: 1 });
    state.replace(data);
    data.fill(0);
    expired = state;
    return encode({ type: 'question', request: 'Read what?' });
  };
  setup.options.application.onRequest = async ({ state }) => {
    const bytes = state.read();
    seen.push(bytes && decode(bytes));
    bytes?.fill(0);
    if (seen.length === 2) state.replace(null);
    return encode({ type: 'answer' });
  };
  const first = await open(t, setup);
  assert.throws(() => expired.read());
  assert.throws(() => expired.replace(null));
  const second = await open(t, setup);
  for (const channel of [first, first, first, second]) assert.equal((await channel.exchange(request)).ok, true);
  assert.deepEqual(seen, [{ page: 1 }, { page: 1 }, null, { page: 1 }]);
});

function delegate(t, owner) {
  const { port1, port2 } = new MessageChannel();
  const grant = exposeWorker(owner, port1, action => action.type === 'continue');
  const worker = connectWorker(port2);
  t.after(() => { grant.revoke(); worker.close(); });
  return { grant, worker };
}

test('worker delegation limits actions and revokes independently while idle', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const { grant, worker } = delegate(t, channel);
  assert.deepEqual(await worker.exchange(encode({ type: 'other' })), { ok: false, reason: 'rejected' });
  assert.equal(setup.calls.length, 1);
  const reply = worker.exchange(request);
  assert.equal((await worker.exchange(request)).reason, 'busy');
  assert.deepEqual(decode((await reply).value), { type: 'answer', result: 'tea' });
  const closed = new Promise(done => worker.closed.addEventListener('abort', done));
  grant.revoke();
  await closed;
  assert.equal((await worker.exchange(request)).reason, 'closed');
  assert.equal((await channel.exchange(request)).ok, true);
});

test('worker and owner share one pending slot and revocation stops a late reply', async t => {
  const setup = example();
  const channel = await open(t, setup);
  const { grant, worker } = delegate(t, channel);
  let started, finish;
  const active = new Promise(resolve => { started = resolve; });
  setup.link.exchange = () => new Promise(resolve => { finish = resolve; started(); });
  const reply = worker.exchange(request);
  await active;
  assert.equal((await channel.exchange(request)).reason, 'busy');
  grant.revoke();
  assert.equal((await reply).reason, 'outcome-unknown');
  assert.equal(channel.closed.reason, 'outcome-unknown');
  finish(new Uint8Array());
});

test('closing the owner retires the worker port', async t => {
  const channel = await open(t, example());
  const { worker } = delegate(t, channel);
  const closed = new Promise(done => worker.closed.addEventListener('abort', done));
  channel.close();
  await closed;
  assert.equal((await worker.exchange(request)).reason, 'closed');
});

test('a transferred worker port advances the same continuation as the owner', async t => {
  const setup = example();
  const owner = await open(t, setup);
  const { port1, port2 } = new MessageChannel();
  const grant = exposeWorker(owner, port1, action => action.type === 'continue' && action.result === 'tea');
  const worker = new Worker(new URL('./worker-client.mjs', import.meta.url), {
    workerData: { port: port2, request }, transferList: [port2],
  });
  t.after(async () => { grant.revoke(); await worker.terminate(); });
  const [result] = await once(worker, 'message');
  assert.deepEqual(decode(result.value), { type: 'answer', result: 'tea' });
  assert.equal((await owner.exchange(request)).ok, true);
  assert.equal(setup.calls.length, 3);
  assert.equal(new Set(setup.calls).size, 1);
});

test('state storage can route opening records separately from active continuations', async t => {
  const setup = example();
  const phases = [];
  const protect = setup.options.state.protect;
  setup.options.state.protect = async (bytes, expires, phase) => {
    phases.push(phase);
    return protect(bytes, expires);
  };
  const channel = await open(t, setup);
  assert.equal((await channel.exchange(request)).ok, true);
  assert.deepEqual(phases, ['opening', 'active', 'active']);
});
