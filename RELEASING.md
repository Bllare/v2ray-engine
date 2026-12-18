# Publishing V2Ray Engine

Only a published, non-prerelease [GitHub Release](https://github.com/Bllare/v2ray-engine/releases) with a matching version tag can trigger an upload. Pushes, pull requests, tag creation alone and manual workflow runs cannot publish.

## One-time setup

For the first release, register a pending GitHub publisher on the [PyPI publishing page](https://pypi.org/manage/account/publishing/). If the project already exists, manage its trusted publishers in the project settings instead.

| PyPI field | Value |
| --- | --- |
| PyPI Project Name | `v2ray-engine` |
| Owner | `Bllare` |
| Repository name | `v2ray-engine` |
| Workflow name | `publish.yml` |
| Environment name | `pypi` |

Use the workflow filename exactly as shown. The matching [GitHub environment](https://github.com/Bllare/v2ray-engine/settings/environments) is named `pypi`. For additional control, restrict deployments to release tags matching `v*` or require a reviewer. No PyPI API token or repository secret is needed.

[PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/) creates the project on the first successful upload. A pending publisher does not reserve the project name.

## Rehearse a release

1. Check the version in [pyproject.toml](pyproject.toml). For version `0.1.0`, use the tag `v0.1.0`.
2. Open [Publish to PyPI](https://github.com/Bllare/v2ray-engine/actions/workflows/publish.yml), select **Run workflow**, choose `main` and enter the expected tag. The tag does not need to exist for a dry run.
3. Check that the Linux and Windows tests, package checks and wheel installation pass. The `publish` job should be **skipped**. Download the `python-distributions` artifact to inspect the wheel and source archive.

The dry run verifies the build and tag. Only an actual upload exercises PyPI authentication.

## Publish a version

1. Confirm the trusted publisher is configured and the version is unused. For subsequent releases, update the version in `pyproject.toml`, commit it and wait for CI to pass.
2. [Draft a GitHub Release](https://github.com/Bllare/v2ray-engine/releases/new) targeting the tested commit. Use its exact version prefixed with `v`. Leave **Set as a pre-release** unchecked.
3. Publish the release when ready for a public upload. The workflow runs [CI](.github/workflows/ci.yml) on that tag and checks the installed wheel version. Only after every check passes does the [publish job](.github/workflows/publish.yml) download those same two artifacts and request an OIDC token.
4. Check [the workflow run](https://github.com/Bllare/v2ray-engine/actions/workflows/publish.yml) and [the PyPI project](https://pypi.org/project/v2ray-engine/). Verify the released version in a fresh virtual environment.

```sh
python -m pip install "v2ray-engine==0.1.0"
python -m pip check
python -m v2ray_engine --help
```

Replace `0.1.0` with the version you released. If an upload fails, inspect the run and PyPI before retrying. PyPI does not allow overwriting a previously uploaded file.
