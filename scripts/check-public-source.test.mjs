import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { requirePublicSource } from './check-public-source.mjs';

const sha = 'a'.repeat(40);
const tag = 'v0.1.0-beta.1';
const env = {
  GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: tag,
  GITHUB_REPOSITORY: 'TechSologic/secure-channel', GITHUB_SHA: sha,
  GITHUB_TOKEN: 'synthetic-token-that-must-not-be-used',
};

test('an anonymous public tag matching the build commit passes', async () => {
  let request;
  const url = await requirePublicSource(env, async (input, options) => {
    request = { input, options };
    return { status: 200, async json() { return { sha }; } };
  });
  assert.equal(url, `https://api.github.com/repos/TechSologic/secure-channel/commits/${tag}`);
  assert.equal(request.input, url);
  assert.deepEqual(Object.keys(request.options.headers).sort(), ['Accept', 'User-Agent']);
  assert.equal(request.options.redirect, 'error');
});

test('private, absent and mismatched tags stop publication', async () => {
  for (const status of [403, 404, 429, 500]) {
    await assert.rejects(
      requirePublicSource(env, async () => ({ status })),
      /Public source tag is unavailable/,
    );
  }
  await assert.rejects(
    requirePublicSource(env, async () => ({ status: 200, async json() { return { sha: 'b'.repeat(40) }; } })),
    /does not match/,
  );
});

test('invalid tag and commit inputs stop before network access', async () => {
  const noFetch = () => { throw new Error('network should not be called'); };
  await assert.rejects(requirePublicSource({ ...env, GITHUB_REF_TYPE: 'branch' }, noFetch), /tag event/);
  await assert.rejects(requirePublicSource({ ...env, GITHUB_REPOSITORY: 'someone/other' }, noFetch), /release repository/);
  await assert.rejects(requirePublicSource({ ...env, GITHUB_REF_NAME: 'other' }, noFetch), /Invalid release tag/);
  await assert.rejects(requirePublicSource({ ...env, GITHUB_SHA: 'bad' }, noFetch), /Invalid build commit SHA/);
});

test('the publish job checks public source before npm publication', () => {
  const workflow = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8');
  const publish = workflow.slice(workflow.indexOf('\n  publish:\n'));
  assert.match(publish, /persist-credentials: false/);
  const check = publish.indexOf('node scripts/check-public-source.mjs');
  const npm = publish.indexOf('npm publish .release/package.tgz');
  assert.ok(check > 0 && npm > check);
});
