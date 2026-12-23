import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { releaseMetadata } from './check-release.mjs';

export function requireBootstrapPublish(manifest, lock, env = {}) {
  const metadata = releaseMetadata(manifest, lock, env);
  if (!metadata.bootstrap || metadata.dist_tag !== 'next' || env.NPM_DIST_TAG !== 'next') {
    throw new Error('Bootstrap publish requires the approved first beta tag and next dist-tag.');
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const manifest = JSON.parse(readFileSync('package.json', 'utf8'));
    const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
    requireBootstrapPublish(manifest, lock, process.env);
    console.log('First beta bootstrap publish gate passed.');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
