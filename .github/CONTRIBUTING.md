# Contributing to twinr

twinr has one maintainer, so review time is the bottleneck. These are the contributions that help most, in order.

## 1. Detection reports

The most useful thing you can send is evidence that a site detects twinr. Open a [detection report](https://github.com/stophydotdev/twinr/issues/new?template=detection_report.yml) with:

- the page and the anti-bot vendor, if you know it
- the status code and the verdict twinr returned
- whether the real browser your persona copies passes on the same machine, network and proxy

That last check matters most. If the real browser fails too, the problem is the IP address or the request pattern, not twinr.

## 2. Bug fixes

Fix one problem per pull request, and link the issue it closes. A small fix of an obvious bug can skip the issue; say why in the PR.

## 3. New features and personas

Open an issue first. A wire-level change has to move a detection result or match captured browser bytes, not just look closer to a browser on paper.

## Pull requests

1. Enable the hooks once: `git config core.hooksPath .githooks`, and run `cargo xtask boringssl`, which writes the patched BoringSSL source every build needs.
2. Make your change. [AGENTS.md](../AGENTS.md) has the code rules; they apply to people and coding agents alike.
3. Run `cargo xtask ci`. It runs every gate CI runs, and it must exit 0.
4. Title the PR `type(scope): what changed`, in lowercase, and fill in the template, including proof that it works.

If an agent wrote the change, say which model and harness at the end of the PR. That is welcome here.

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.
