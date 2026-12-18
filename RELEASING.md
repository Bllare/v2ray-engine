# Release checklist

CI builds and checks distributions on pushes and pull requests. It has read-only repository access and never publishes to a package index.

1. Confirm that you control the intended project name on PyPI. The GitHub repository name does not reserve a package name.
2. Set a new version in `pyproject.toml`, commit it, and wait for CI to pass.
3. Start in a clean checkout of that commit, with an empty `dist/` directory. Use Python 3.10+ in a fresh virtual environment.

```sh
python -m pip install ".[dev]"
python -m pytest -q
python -m build
python -m twine check --strict dist/*
```

The build creates a source archive and builds a wheel from that archive. Inspect both for the expected code, metadata and MIT license. Keep local binaries, proxy lists and credentials out of the distributions. Install the wheel in a separate environment and run `v2ray-engine --help`. Tag the tested commit with the corresponding version, for example `v0.1.0`.

## Optional upload

Only run upload commands when you intend to publish. TestPyPI and PyPI have separate accounts and credentials. Use the same two verified files for each upload.

```sh
python -m twine upload --repository testpypi dist/*
```

After checking the TestPyPI page, publish to PyPI when ready.

```sh
python -m twine upload dist/*
```

Provide authentication through Twine's prompt or an approved credential store. Keep tokens out of the repository. See the [Python Packaging User Guide](https://packaging.python.org/en/latest/tutorials/packaging-projects/) for details.
