There are many ways to contribute to Open Notion. We want to help developers know exactly how users are interacting with their stuff, in a way that doesn't send data to 3rd parties.

# Creating a PR

Open a [pull request](https://github.com/kawakaze430/open-notion/pulls) in the Open Notion repository if you want to make an update.

We recommend you create an [issue](https://github.com/kawakaze430/open-notion/issues) if one doesn't already exist, and continue the conversation on the issue to get more info/alignment on what to build.

We don't assign issues to individuals. If you want to work on something, just create a pull request and link the issue.

For more information on how we review PRs, please refer to the [upstream handbook](https://posthog.com/handbook/engineering/how-we-review).

# External PRs: what to expect

We welcome contributions. A few quick notes so you know how we operate:

The [development guide](AGENTS.md) and [repository docs](docs/) describe local checks. CI permissions depend on the fork and the workflow being run.

Before we do a full review, please:

- Ensure that you've run tests locally and resolved any merge conflicts before submitting.
- Respond to automated review feedback (e.g. AI bot review comments) where applicable.
- Keep the change focused; add tests and docs where it meaningfully improves clarity.
- Follow existing patterns and conventions in the areas you touch.
- If AI helped write your contribution, read our [AI contributions policy](AI_POLICY.md) — we expect disclosure and full understanding of the code you submit.

Escalation/deferral can happen for security-sensitive or critical paths, unclear product impact, or when support load is high—another engineer may pick it up later. We sometimes reward helpful contributions with merch even if a PR doesn’t merge.

# Issues

Spotted a bug? Has deployment gone wrong? Do you have user feedback? Raise an issue for the fastest response.

... or pick up and fix an issue if you want to do a Pull Request.

## Issues with paid features

We prefer not to accept external contributions for paid features. If you don't see the feature on your local build, it's most probably paid.

# Feature requests

Request features in the [Open Notion issue tracker](https://github.com/kawakaze430/open-notion/issues). We love every idea. Please give us as much context on the why as possible.

# Features

We strive to keep our [roadmap](https://posthog.com/roadmap) up-to-date, while our [WIP page](https://posthog.com/wip) lists the features we're actively working on. We aren't generally expecting contributions towards these fronts since we've already decided who's going to be working on it and have allocated enough resources towards it.

As a rule of thumb - if you wanna work on a specific feature that fits with helping developers understand product usage and/or extending PostHog to ingest more of their customer's data, we'll generally like it.

If you are at all unsure, just raise an issue to discuss it first, and we'll attempt to respond very quickly.

## open-notion Verification Gate

Before opening a PR, run `ruff format --check`, `ruff check`, `mypy`, `pytest` (emitting JSON report), and `node scripts/ci/verify-pr-evidence.mjs --test-report <report.json>`.
