# Releasing

Releases use a **Release** button, a draft you check over, and immutable releases; publishing is a final approval step on the workflow run.

1. Add a `## X.Y.Z - YYYY-MM-DD` section to `CHANGELOG.md` (it becomes the release notes), then commit and push to `main`.
2. On GitHub, open **Actions → Release → Run workflow**, enter the version and run it. It refuses to run if it isn't on `main`, the version isn't `X.Y.Z`, the tag already exists, or `CHANGELOG.md` has no section for it.
3. It runs the same jobs as every push (`ci.yml`): lint, unit tests, the end-to-end suite, the VIB build and `tests/check-vib.sh`. Only if all of them pass does it tag the commit `vX.Y.Z` and make a **draft** release with `acme-esxi.vib`, `acme-esxi-offline-bundle.zip`, `SHA256SUMS` and the changelog section as notes, after checking the VIB is version `X.Y.Z-0.0.0` and attesting its build provenance.
   (Pushing a `vX.Y.Z` tag yourself does the same. If you made the draft by hand first, CI attaches the files to it.)
4. Edit the draft's title and notes if you like, and try the downloads. `0.x` versions are trial releases: the workflow marks them as pre-releases (never "Latest"), both on the draft and again when publishing.
5. Approve the waiting **Publish release** job on the workflow run (**Review deployments**). It checks the draft still holds the three files, then publishes it. Don't publish the draft by hand: the job would then fail its check, though the release itself would be fine.

Releases are immutable: once published, files can't be added or replaced and the tag can't be reused, so a mistake means a new version. A draft that wasn't approved can be fixed and re-run; CI replaces its files.

## One-time setup

In **Settings → Environments**, create an environment named `release`:

- **Required reviewers:** yourself (and anyone else who may publish).
- **Prevent self-review:** off, since you start the releases yourself.
- **Deployment branches and tags:** "Selected branches and tags", with a branch rule `main` (the Release button runs from `main`) and a tag rule `v*.*.*` (for tags pushed by hand).

Without required reviewers, the publish job runs without waiting, and GitHub creates an unprotected environment on the first run if none exists.

## Site

The project page at [natethesage.github.io/acme-esxi](https://natethesage.github.io/acme-esxi/) is built from `site/` by `.github/workflows/site.yml`, with download links for the newest published release (a pre-release shows the pre-release notice). It updates by itself when a release is published, and when `site/` changes on `main`; you can also run **Actions → Site → Run workflow**. To preview it, run `sh site/build.sh /tmp/site 1.2.3` (add `--prerelease` for that version) and open `/tmp/site/index.html`.

One-time setup: **Settings → Pages → Build and deployment → Source: GitHub Actions**. Until then the workflow publishes nothing and says so.
