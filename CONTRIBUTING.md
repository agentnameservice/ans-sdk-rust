# Contributing

Follow the [ANS contribution guide](https://github.com/agentnameservice/.github/blob/main/CONTRIBUTING.md)
and [governance](https://github.com/agentnameservice/governance/blob/main/GOVERNANCE.md).
They define DCO sign-off, pull request review, issue references, and disclosure
of AI assistance.

The [Code of Conduct](CODE_OF_CONDUCT.md) applies to all participation.
Report vulnerabilities privately using [SECURITY.md](SECURITY.md).
The repository's [Maintainers](MAINTAINERS.md) handle reviews and releases.

## Licensing new contributions

This policy applies to new original contributions submitted after its adoption.
By submitting such a contribution for inclusion in ANS, you agree to license it
under the [Apache License, Version 2.0](LICENSE), including its copyright and
patent grants. Only submit material that you have the right to license on those
terms, and sign off each commit under the Developer Certificate of Origin below.

Pre-existing contributions retain the licenses under which they were submitted.
In particular, earlier MIT-licensed contributions remain under
[LICENSES/MIT.txt](LICENSES/MIT.txt); this policy does not claim an Apache patent grant from
those contributors for their earlier work. Preserve existing copyright and
third-party license notices when modifying or incorporating material.

## Development

See the [examples and usage guide](README.md#examples) in the README.
The [CI workflow](.github/workflows/build-sdk.yml) lists the build, test,
formatting, and lint checks used for this workspace.

Dependency vulnerabilities are reported in the CI job summary and `audit-report`
artifact without blocking pull requests. The daily **Dependency Security** workflow
fails on known vulnerabilities so maintainers can receive GitHub Actions failure
notifications. License, banned-package, and dependency-source checks still block
pull requests.
