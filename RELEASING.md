# Preparing a release

The intended GitHub repository is `TechSologic/secure-channel`. Confirm the owner
and spelling before connecting a remote. Keep the package private during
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

## Enable publishing after approval

- Confirm npm scope ownership and package availability. If npm requires a
  first release to establish ownership, complete that step separately with
  the reviewed artifact and an authorized maintainer. Keep tokens out of Git.
- Protect the release tags and configure a GitHub environment named `npm`
  with required reviewers. Configure [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)
  for `TechSologic/secure-channel`, workflow `release.yml`, environment `npm`.
  Only the publish job requests an OIDC token.
- Set `repository.type` to `git` and `repository.url` to
  `git+https://github.com/TechSologic/secure-channel.git`. Remove `private: true`
  only in a reviewed release change. Choose an unused version, synchronize
  `package-lock.json`, rerun checks and review the resulting archive again.
- Set the GitHub **repository** variable `NPM_PUBLISH_ENABLED` to `true`.
  Push a release tag matching `v` plus the exact package version on the reviewed
  commit. A prerelease uses `next` and a stable release uses `latest`.
  The publish job verifies the downloaded digest and publishes the same
  tarball with public access and lifecycle scripts disabled.
- Check the published version, integrity and dist-tag before upgrading
  consumers. Unset the variable to suspend future publishes. This does
  not undo an existing publication.
