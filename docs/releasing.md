# Releasing

For maintainers. The crates, the npm package and the Python package share one version.

1. In a pull request, raise the version in `Cargo.toml` and `packages/node/package.json`, and rename `## Unreleased` in [`CHANGELOG.md`](../CHANGELOG.md) to the tag, such as `## v0.2.0`. Python takes its version from `Cargo.toml`.
2. Merge it, and push a tag `v` with the version, such as `v0.2.0`. Only a maintainer does.

The tag starts two workflows. They check that the versions agree, build everything and publish it.

| Workflow | Publishes | With |
|---|---|---|
| [`release`](../.github/workflows/release.yml) | The crates to crates.io, and a GitHub release with the notes | The secret `CARGO_REGISTRY_TOKEN` |
| [`packages`](../.github/workflows/packages.yml) | `@stophy/twinr` to npm and `twinr` to PyPI, compiled for every platform | The secret `NPM_TOKEN`, and trusted publishing for PyPI |

A pull request that touches the release or the packages runs the same steps without publishing. Name the release's branch `chore/release-` and its version: only then do the macOS jobs run. You can start either workflow by hand for a trial too.

## The changelog

A pull request that users will notice adds one short line for each change under `## Unreleased`. Use plain words, with no code blocks, bold or links, under one of these headings: New, Faster and lighter, Changed, May break your code, Fixed, Security. The release notes on GitHub are the version's section.

## New browser versions

The [`release-watch`](../.github/workflows/release-watch.yml) workflow looks for a new Chrome every day and opens a pull request with its recording. [Capturing](../crates/twinr/profiles/CAPTURING.md) has the steps for doing it by hand.

After a new version lands, change it in:

- the tables in [`README.md`](../README.md) and [`guide/browsers.md`](guide/browsers.md)
- the READMEs of the [Python](../packages/python/README.md), [Node.js](../packages/node/README.md) and [Rust](../crates/twinr/README.md) packages
- [`llms.txt`](../llms.txt)
