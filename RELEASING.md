# Preparing a release

The intended GitHub repository is `TechSologic/secure-channel`. Confirm the owner
and spelling before connecting a remote. Keep publishing disabled during
review. Both workflows run on GitHub-hosted Ubuntu with Node.js 24.

## Validate a candidate

1. Review the complete Git diff, license and package contents. Run the commands
   in `.github/workflows/ci.yml` from a clean checkout. The packaging script
   checks the archive contents and imports every public entry point from a fresh
   installation. The local output is `.release/package.tgz`.
2. Leave the repository variable `NPM_PUBLISH_ENABLED` unset. Run the
   **npm release** workflow manually. Inspect the `npm-package` artifact
   and compare its SHA-256 with the release job output. Manual runs only validate.
3. Check the application integration separately. The standalone workflow
   uses only this repository and synthetic examples.

The npm archive contains built code and declarations, not the complete source
tree. Its corresponding source must be publicly available at the exact release
tag before npm publication. The release workflow checks the tag anonymously
against the build commit in its publish job; validation-only runs work while
the repository remains private.

## First public beta: one-time token bootstrap

1. Confirm ownership of the `@techsologic` npm scope and that
   `@techsologic/secure-channel@0.1.0-beta.1` is unused. Review the exact
   package archive and source commit. Protect release tags and configure a
   GitHub environment named `npm` with required reviewers.
2. Create a one-day [npm granular access token](https://docs.npmjs.com/creating-and-viewing-access-tokens/)
   limited to the `@techsologic` scope with **Packages and scopes: Read and
   write (publish and stage)** and **Bypass 2FA** for CI publishing. Store it
   only as the `npm` environment secret `NPM_BOOTSTRAP_TOKEN`. Do not put it
   in Git or a repository-level secret. [npm plans to end direct publishing
   with bypass-2FA tokens in 2027](https://github.blog/changelog/2026-12-14-npm-ending-bypass-2fa-direct-publishing-feb-28-2027-whats-next-ga/);
   recheck this procedure if the first release is delayed.
3. Set GitHub **repository** variables `NPM_PUBLISH_ENABLED=true` and
   `NPM_BOOTSTRAP_ENABLED=true`. Make the GitHub repository public before
   pushing `v0.1.0-beta.1` on the reviewed commit. Confirm an unauthenticated
   reader can open that exact source tag. Manual workflow runs only validate.
   On the tag push, the publish job checks the public tag against the build
   commit, verifies the archive digest, and rejects a missing token or any
   version/tag other than the first beta. It publishes the validated archive
   with `--provenance --access public --tag next --ignore-scripts`.
4. Check the published version, archive integrity, `next` dist-tag and
   provenance. Immediately delete the environment secret, revoke the token,
   and unset both repository variables. This does not undo the publication.

## Later releases: npm trusted publishing

After the first version exists, configure [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)
for `TechSologic/secure-channel`, workflow `release.yml`, environment `npm`
near the next release: a new configuration expires unless its first OIDC
publish succeeds within two days. Select **Allow npm publish**; new
configurations otherwise allow only staged publishing. Keep the `npm`
environment reviewers and `id-token: write` on the publish job. No npm token
is needed for the OIDC publish step.

For each later release, choose an unused version, synchronize
`package-lock.json`, review the package and source, and rerun validation. Keep
`NPM_BOOTSTRAP_ENABLED` unset. Set `NPM_PUBLISH_ENABLED=true` only for the
approved release. Push the matching `v` plus package-version tag on the
reviewed commit after the source repository is public. The publish job checks
the public tag and archive digest before publishing; prereleases use `next`
and stable releases use `latest`. Verify the published version, integrity,
dist-tag and provenance, then unset `NPM_PUBLISH_ENABLED`.
After the first successful OIDC publish, set npm package publishing access to
**Require two-factor authentication and disallow tokens** so subsequent
publishes use the reviewed trusted publisher.
