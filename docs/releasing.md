# Releasing

Releases are made by `.github/workflows/release.yml` when an `X.Y.Z` tag is pushed (no `v` prefix). The repository has **immutable releases** on, so a published release, its files and its tag can never change. The workflow therefore finishes the release completely as a draft and publishes it only after a maintainer approves.

1. **CI.** The tagged commit runs the same jobs as every push (`ci.yml`): lint, unit tests, the end-to-end suite, the VIB build and `tests/check-vib.sh`.
2. **Draft.** The workflow checks that the VIB is version `X.Y.Z-0.0.0`, writes `SHA256SUMS`, attests the build provenance of the VIB and the offline bundle, and creates a **draft** release with all three files. `0.x` versions are marked as pre-releases.
3. **Approval.** The `Publish release` job waits on the `release` environment. Review the draft under **Releases** (download the files and test them if you like), then approve the deployment on the workflow run.
4. **Publish.** The job checks that the draft still has exactly the files the run attached, then publishes it. From then on it is immutable.

If a run fails or is rejected before publishing, fix the cause and re-run the workflow: an earlier draft of the same tag is replaced. A published version cannot be released again; tag a new version instead.

## One-time setup

In **Settings → Environments**, create an environment named `release`:

- **Required reviewers:** add yourself (and anyone else who may approve releases).
- **Prevent self-review:** leave it off if you push the tags yourself, or you can't approve your own release.
- **Deployment branches and tags:** "Selected branches and tags", with a tag rule `[0-9]*.[0-9]*.[0-9]*`.

Without the environment's required reviewers, GitHub creates the environment on the first run with no protection and the release is published without waiting.

Also recommended: a tag ruleset (**Settings → Rules → Rulesets**) for `[0-9]*.[0-9]*.[0-9]*` that restricts creation, update and deletion to maintainers.

## Checklist before tagging

- `CHANGELOG.md`: the release's section is named and dated (pre-releases can skip this).
- The real-host checklist in [ROADMAP.md](../ROADMAP.md) has been run on the previous pre-release, for a final release.
