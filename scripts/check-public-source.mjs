import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repository = 'TechSologic/secure-channel';
const tagPattern = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const shaPattern = /^[0-9a-f]{40}$/;

export async function requirePublicSource(env, fetchCommit = fetch) {
  const {
    GITHUB_REF_TYPE: refType,
    GITHUB_REF_NAME: tag,
    GITHUB_REPOSITORY: sourceRepository,
    GITHUB_SHA: expectedSha,
  } = env ?? {};
  if (refType !== 'tag') throw new Error('Public source check requires a tag event.');
  if (sourceRepository !== repository) throw new Error('Unexpected release repository.');
  if (typeof tag !== 'string' || !tagPattern.test(tag)) throw new Error('Invalid release tag.');
  if (typeof expectedSha !== 'string' || !shaPattern.test(expectedSha)) {
    throw new Error('Invalid build commit SHA.');
  }
  const url = `https://api.github.com/repos/${repository}/commits/${encodeURIComponent(tag)}`;
  const response = await fetchCommit(url, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'secure-channel-public-source-check',
    },
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
  if (response.status !== 200) throw new Error(`Public source tag is unavailable (HTTP ${response.status}).`);
  const commit = await response.json();
  if (commit?.sha !== expectedSha) throw new Error('Public source tag does not match the build commit.');
  return url;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const url = await requirePublicSource(process.env);
    console.log('Verified anonymous public source for', url);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
