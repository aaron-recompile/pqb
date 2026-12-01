# Contributing

This is research code, so careful reviews, reproductions and bug reports are worth more than new
features.

- **Security problems:** do not open a public issue; see [SECURITY.md](SECURITY.md).
- **Bugs and questions:** open a GitHub issue with the component (`pqb/`, `js/`,
  `grinder/`, `explorer/`, `whitepaper/`) and the steps to reproduce.
- **Pull requests:** keep them small, include a test, and run the suites for what you touched
  (the suites CI runs, in [.github/workflows/ci.yml](.github/workflows/ci.yml)):

  ```console
  $ cd pqb && make test          # in a throwaway $PQB_HOME, never your ~/.pqb
  $ cd js && npm ci && npm test
  $ cd explorer && npm ci && npm test
  ```

Ground rules:

- **Never hand-edit `pqb/src/pqb/_research/`.** It is vendored research code plus Bitcoin
  Core's test framework; `pqb/tools/vendor.py --check` must keep reproducing it byte for byte.
- **Byte-identical ports.** `js/` must reproduce the Python exactly. If you change what pqb
  builds, regenerate the vectors (`make js-vectors-check` in `pqb/`) and keep both suites green.
- **Pin dependencies exactly** and commit lockfiles. No new dependency without a reason.
- **No secrets** in code, tests or docs: no API keys, seeds or private keys. Test seeds must be
  fixed values that never held funds, and say so.
- **Numbers carry their source.** A figure in the docs or the whitepaper should trace to code, a
  test or a measurement.

By contributing you agree that your contribution is licensed under the MIT licence
([LICENSE](LICENSE)).
