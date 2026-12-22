import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { releaseMetadata } from './check-release.mjs';

const name = JSON.parse(readFileSync('package.json', 'utf8')).name;
const repo = 'TechSologic/' + name.split('/')[1];
function check(overrides = {}, event = {}) {
  const manifest = {
    name, version: '1.0.0', repository: { url: 'git+https://github.com/' + repo + '.git' },
    ...overrides,
  };
  const lock = { name, version: manifest.version, packages: { '': manifest } };
  return releaseMetadata(manifest, lock, {
    GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v' + manifest.version,
    GITHUB_EVENT_NAME: 'push', GITHUB_REPOSITORY: repo, NPM_PUBLISH_ENABLED: 'true', ...event,
  });
}

test('manual, branch and disabled runs only validate', () => {
  for (const env of [
    { GITHUB_EVENT_NAME: 'workflow_dispatch' }, { GITHUB_REF_TYPE: 'branch' },
    { NPM_PUBLISH_ENABLED: undefined }, { GITHUB_EVENT_NAME: 'pull_request' },
  ]) assert.equal(check({}, env).publish, false);
});
test('publishing requires a matching package, repository, tag and public manifest', () => {
  assert.throws(() => check({ private: true }), /private/);
  assert.throws(() => check({ repository: undefined }), /repository/);
  assert.throws(() => check({ name: 'other' }), /package name/);
  assert.throws(() => check({}, { GITHUB_REPOSITORY: 'other/repo' }), /repository/);
  assert.throws(() => check({}, { GITHUB_REF_NAME: 'v1.0.1' }), /tag/);
});
test('prereleases go to next and stable versions go to latest', () => {
  assert.equal(check().publish, true);
  assert.equal(check().dist_tag, 'latest');
  assert.equal(check({ version: '1.0.0-alpha.1' }).dist_tag, 'next');
});
