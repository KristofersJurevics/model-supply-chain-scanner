# Contributing

Thanks for looking. This is a small, dependency-free tool, and I'd like to keep it that way: standard library
only, Python 3.10+.

## Setup

```bash
git clone https://github.com/Saivignesh-1177/model-supply-chain-scanner && cd model-supply-chain-scanner
python -m unittest -v
python -m modelscan_lite samples samples && python -m modelscan_lite scan samples   # expect exit code 2
```

There is nothing to install. A virtualenv is optional.

## Fixture rules (please read)

- **Never commit a weaponized file**, and never write a test that unpickles anything. Build fixtures at test
  time, and use a harmless callable such as `os.getcwd` as the payload. The scanner flags the module, not the
  function's effect, so a harmless payload tests exactly the same path.
- If you need an unusual opcode sequence, write it as bytes and check it with `pickletools.dis`, the way
  `modelscan_lite/samples.py` does.

## Common changes

- **Add a dangerous import**: add it to `DANGEROUS` in `modelscan_lite/pickle_scan.py` (module to `None` for
  "everything in it", or a set of names) and add a test that a pickle importing it is `dangerous`.
- **Add a safe rebuild function**: add the fully qualified name to `SAFE_REFS`, with a test that a realistic
  checkpoint using it is `clean`. Explain in the PR where real checkpoints use it; the allowlist should stay
  short.
- **Add a format**: add a `scan_<format>` function in `modelscan_lite/formats.py`, route to it in `scan_file`,
  add its extension to `iter_model_files`, and add both a clean and a flagged fixture.

## Pull requests

- One change per PR, with a test that fails before it and passes after.
- `python -m unittest -v` must pass on 3.10 and 3.12 (CI checks both).
- Keep the README honest: if behaviour or numbers change, update the output shown there from a real run.

Bypasses that let a dangerous import through as `clean` are security issues. Please report them privately as
described in [SECURITY.md](SECURITY.md), not as a public issue or PR.

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
