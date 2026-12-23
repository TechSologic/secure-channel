import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { requireBootstrapPublish } from './check-bootstrap-publish.mjs';

const repository = 'TechSologic/secure-channel';
const manifest = {
  name: '@techsologic/secure-channel', version: '0.1.0-beta.1',
  repository: { url: `git+https://github.com/${repository}.git` },
};
const lock = { name: manifest.name, version: manifest.version, packages: { '': manifest } };
const env = {
  GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v0.1.0-beta.1',
  GITHUB_EVENT_NAME: 'push', GITHUB_REPOSITORY: repository,
  NPM_PUBLISH_ENABLED: 'true', NPM_BOOTSTRAP_ENABLED: 'true',
  NPM_DIST_TAG: 'next',
};

test('bootstrap preflight accepts the approved first beta without a token', () => {
  assert.doesNotThrow(() => requireBootstrapPublish(manifest, lock, env));
});

test('bootstrap publish rejects other tags, channels, repositories and modes', () => {
  for (const change of [
    { GITHUB_REF_NAME: 'v0.1.0-beta.2' }, { NPM_DIST_TAG: 'latest' },
    { GITHUB_REPOSITORY: 'someone/other' }, { NPM_BOOTSTRAP_ENABLED: 'false' },
    { NPM_PUBLISH_ENABLED: 'false' }, { GITHUB_EVENT_NAME: 'workflow_dispatch' },
  ]) assert.throws(() => requireBootstrapPublish(manifest, lock, { ...env, ...change }));
  const newer = { ...manifest, version: '0.1.0-beta.2' };
  const newerLock = { name: newer.name, version: newer.version, packages: { '': newer } };
  assert.throws(() => requireBootstrapPublish(newer, newerLock, {
    ...env, GITHUB_REF_NAME: 'v0.1.0-beta.2',
  }), /restricted to 0\.1\.0-beta\.1/);
});

test('workflow isolates the token and publishes the validated artifact with provenance', () => {
  const workflow = readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8');
  assert.match(workflow, /bootstrap: \$\{\{ steps\.metadata\.outputs\.bootstrap \}\}/);
  assert.match(workflow, /NPM_BOOTSTRAP_ENABLED: \$\{\{ vars\.NPM_BOOTSTRAP_ENABLED \}\}/);
  const publish = workflow.slice(workflow.indexOf('\n  publish:\n'));
  const source = publish.indexOf('node scripts/check-public-source.mjs');
  const digest = publish.indexOf('sha256sum --check --strict');
  const preflight = publish.indexOf('name: Check one-time first beta bootstrap');
  const bootstrap = publish.indexOf('name: Publish first beta with protected bootstrap token');
  const oidc = publish.indexOf('name: Publish the validated artifact using OIDC');
  assert.ok(source >= 0 && digest > source && preflight > digest && bootstrap > preflight && oidc > bootstrap);
  const preflightStep = publish.slice(preflight, bootstrap);
  const bootstrapStep = publish.slice(bootstrap, oidc);
  const oidcStep = publish.slice(oidc);
  assert.match(preflightStep, /if: needs\.validate\.outputs\.bootstrap == 'true'/);
  assert.match(preflightStep, /node scripts\/check-bootstrap-publish\.mjs/);
  assert.doesNotMatch(preflightStep, /NPM_BOOTSTRAP_TOKEN|NODE_AUTH_TOKEN/);
  assert.match(bootstrapStep, /if: needs\.validate\.outputs\.bootstrap == 'true'/);
  assert.match(bootstrapStep, /NODE_AUTH_TOKEN: \$\{\{ secrets\.NPM_BOOTSTRAP_TOKEN \}\}/);
  const tokenCheck = bootstrapStep.indexOf('if [ -z "${NODE_AUTH_TOKEN:-}" ]; then');
  const npmPublish = bootstrapStep.indexOf('npm publish .release/package.tgz');
  assert.ok(tokenCheck >= 0 && npmPublish > tokenCheck);
  assert.match(bootstrapStep, /exit 1/);
  assert.match(bootstrapStep, /npm publish \.release\/package\.tgz --provenance --access public/);
  assert.match(bootstrapStep, /--tag "\$NPM_DIST_TAG" --ignore-scripts/);
  assert.match(oidcStep, /if: needs\.validate\.outputs\.bootstrap != 'true'/);
  assert.match(oidcStep, /npm publish \.release\/package\.tgz --provenance --access public/);
  assert.doesNotMatch(oidcStep, /NPM_BOOTSTRAP_TOKEN|NODE_AUTH_TOKEN/);
});
