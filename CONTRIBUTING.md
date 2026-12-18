# Contributing Guide

This document describes the requirements for committing to this repository.

## Developer Certificate of Origin (DCO)

In order to contribute to this project, you must sign each of your commits to
attest that you have the right to contribute that code. This is done with the
`-s`/`--signoff` flag on `git commit`. More information about DCO can be found
[here](https://developercertificate.org/)

## Pull Request Management

All code that is contributed to oci-distribution must go through the Pull
Request (PR) process. To contribute a PR, fork this project, create a new
branch, make changes on that branch, and then use GitHub to open a pull request
with your changes.

Every PR must be reviewed by at least one Core Maintainer of the project. Once
a PR has been marked "Approved" by a Core Maintainer (and no other core
maintainer has an open "Rejected" vote), the PR may be merged. While it is fine
for non-maintainers to contribute their own code reviews, those reviews do not
satisfy the above requirement.

## Code organization

The asynchronous client implements the OCI Distribution operations.
The blocking client wraps the asynchronous client. Keep registry logic
in the asynchronous client to avoid duplicating behavior.

Private modules group client operations by responsibility. Each module
can add methods to `Client` through its own `impl Client` block. Use
re-exports to keep public paths stable when you move types between modules.

When adding functionality:

- Extend the module responsible for the operation. Create a new module
  if the operation introduces a separate responsibility.
- Keep internal items private. If other modules need access, use the
  narrowest visibility that allows it.
- Test private implementation details in the module that owns them.
- Use the shared client test harness to test behavior common to the
  asynchronous and blocking clients.

## Formatting

We use nightly rustfmt to group imports by source and combine imports from
one crate. You can still use stable Rust to build and test the code.

Install nightly rustfmt:

```sh
rustup toolchain install nightly --profile minimal --component rustfmt
```

Run `just fmt` before you commit. To check formatting without changing
files, run `just check-fmt`. The `just test` recipe also runs this check.

## Code of Conduct

This project has adopted the [CNCF Code of
Conduct](https://github.com/cncf/foundation/blob/master/code-of-conduct.md).
