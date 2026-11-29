# Releasing

NullClaw uses [CalVer](https://calver.org/) for `build.zig.zon` in the dotted form `YYYY.M.D` (e.g. `2026.11.30`). Release tags use the compact form `vYYYYMMDD` (e.g. `v20261130`), which is also the version string embedded in the binary.

Pushing a `v*` tag triggers [release.yml](.github/workflows/release.yml). The workflow runs on Ubuntu only: it runs the test suite, builds a static `x86_64-linux-musl` `ReleaseSmall` binary, and publishes the binary, a `.tar.gz`, and a SHA-256 file as a GitHub Release. There are no other platform targets, no nightly builds, no `nullbuilder` dependency, and no Docker publishing.

## Steps

1. **Update and commit CI/docs changes to `main`**

   ```bash
   git checkout main
   git pull origin main
   ```

   Workflow and documentation changes go to `main` first so the release branch is cut from a complete tree.

2. **Create a release branch**

   ```bash
   git checkout -b release/vYYYYMMDD
   ```

3. **Bump the version in `build.zig.zon`** to today's date:

   ```diff
   - .version = "2026.11.29",
   + .version = "2026.11.30",
   ```

4. **Commit the version bump**

   ```bash
   git add build.zig.zon
   git commit -m "vYYYYMMDD"
   ```

5. **Tag and push the branch**

   ```bash
   git tag vYYYYMMDD
   git push origin release/vYYYYMMDD --tags
   ```

   The tag push runs the release workflow. If it fails, fix on the branch, move the tag, and push again:

   ```bash
   git tag -f vYYYYMMDD
   git push origin release/vYYYYMMDD --tags --force
   ```

6. **Create a PR once the release build passes**

   ```bash
   gh pr create --title "vYYYYMMDD" --body "Version bump for vYYYYMMDD release."
   ```

7. **Merge the PR**

## Notes

- The tag is created on the release branch so the workflow runs before merging to `main`.
- If multiple releases happen on the same day, append a patch number (e.g. `v20261130.1`), though this should be rare.
- Release assets are built locally by the workflow from the tagged commit; do not upload binaries built from a dirty tree.