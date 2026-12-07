# Architecture

`modelscan_lite` is four small modules and a CLI, about 300 lines of standard-library Python. Nothing in it
calls `pickle.load`, `torch.load` or any other deserializer. The only parser that touches pickle bytes is
`pickletools.genops`, which reads opcodes and does not execute them.

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart TB
    CLI["__main__.py<br/>scan / pin / verify / samples"] --> IT["formats.iter_model_files<br/>*.pkl *.pickle *.pt *.pth *.bin *.ckpt *.joblib *.safetensors"]
    IT --> SF["formats.scan_file"]
    SF -->|".safetensors suffix"| ST["formats.scan_safetensors<br/>8-byte length, 100 MiB cap, JSON, offsets"]
    SF -->|"zipfile.is_zipfile"| ZP["every member ending in .pkl"]
    SF -->|"otherwise"| RP["whole file as a pickle"]
    ZP --> PS["pickle_scan.scan_pickle_bytes<br/>genops walk, string stack, memo map"]
    RP --> PS
    PS --> CL["pickle_scan.classify<br/>DANGEROUS first, then SAFE_REFS, else unknown"]
    CL --> FR["formats.FileReport.verdict<br/>error > malicious > review > clean"]
    ST --> FR
    FR --> EX["exit code: worst of 0 clean, 1 review/error, 2 malicious"]
    CLI --> MF["manifest.build / manifest.verify<br/>SHA-256 per file, model.manifest.json"]
    CLI --> SM["samples.write_samples<br/>six hand-assembled harmless artifacts"]
```

## Modules

| file | what it does |
|---|---|
| `modelscan_lite/pickle_scan.py` | `scan_pickle_bytes` walks the opcode stream. String pushes go on a small stack; `PUT`/`BINPUT`/`MEMOIZE` record them in a memo map and `GET`/`BINGET` bring them back, so `STACK_GLOBAL` (protocol 4 and 5) resolves to the real module and name even when the strings came from the memo. `GLOBAL` and `INST` carry the name inline. A `STACK_GLOBAL` without two known strings is recorded as `?.?`, severity unknown. Any parser exception becomes `ValueError`: a malformed stream is an error, never a guess. `classify` checks the denylist first by exact module or root module, then the allowlist by exact or dotted-prefix match, so `builtins.setattr` can't pass as `builtins.set`. |
| `modelscan_lite/formats.py` | Picks the container. Safetensors files get structural checks only (they hold no code). Zip files are treated as PyTorch checkpoints and each `*.pkl` member is scanned. Everything else in the extension list is read as a raw pickle, whatever its name. `FileReport.verdict` turns errors and import severities into one verdict. |
| `modelscan_lite/manifest.py` | `build` hashes each file with SHA-256 (1 MiB chunks) into a path to digest map; `verify` reports `missing:` and `modified:` entries. |
| `modelscan_lite/samples.py` | Writes the demo set. Each pickle is a byte string of opcodes written in the source, checked by `pickletools.dis` in development and by the tests, so no payload object ever exists in the generator's process. |
| `modelscan_lite/__main__.py` | argparse CLI. `scan` prints text or `--json` and exits with the worst verdict's code; `pin` writes `model.manifest.json`; `verify` exits 2 on any problem. |

## Trust boundaries

- Input files are hostile. The scanner reads them as bytes and as a zip directory listing; it never imports
  anything named inside them.
- A zip bomb or a very large pickle costs memory, because members and files are read whole. That is a known
  gap for a CI gate on untrusted uploads; run it with a memory limit.
- The manifest is only as trustworthy as where you store it. Keep it next to the deploy config, not next to
  the artifacts it describes.
