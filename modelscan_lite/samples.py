"""Write a small set of harmless sample artifacts to scan.

  python -m modelscan_lite samples ./samples

Every file is assembled byte by byte from pickle opcodes, so nothing here calls pickle.dumps on a live
payload object and nothing is ever unpickled. The "malicious" samples import os.getcwd, which only reads the
current directory if someone did load them. A real attack would name os.system or subprocess.Popen in the
same position, and the scanner flags the os module either way.
"""
import json
import struct
import zipfile
from pathlib import Path

# Protocol 0, readable on purpose: {'weights': [0.1, 0.2], 'config': os.getcwd()}
GETCWD_P0 = (
    b"(dp0\n"
    b"S'weights'\np1\n(lp2\nF0.1\naF0.2\nas"
    b"S'config'\np3\ncos\ngetcwd\np4\n(tRp5\ns."
)

# Protocol 2: OrderedDict([('weight', [0.5]), ('hook', os.getcwd())]), the shape of a torch state dict
GETCWD_P2 = (
    b"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01("
    b"X\x06\x00\x00\x00weightq\x02]q\x03G?\xe0\x00\x00\x00\x00\x00\x00a"
    b"X\x04\x00\x00\x00hookq\x04cos\ngetcwd\nq\x05)Rq\x06u."
)

# A plain state dict: only collections.OrderedDict, which is on the allowlist
CLEAN_P2 = (
    b"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01("
    b"X\x06\x00\x00\x00weightq\x02]q\x03(G?\xb9\x99\x99\x99\x99\x99\x9aG?\xc9\x99\x99\x99\x99\x99\x9ae"
    b"X\x04\x00\x00\x00biasq\x04]q\x05G\x00\x00\x00\x00\x00\x00\x00\x00au."
)

# A custom layer class the scanner has never heard of: not known-bad, not known-good
CUSTOM_P2 = b"\x80\x02cmylib.layers\nCustomHead\nq\x00)Rq\x01."


def _safetensors() -> bytes:
    header = json.dumps({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}).encode()
    return struct.pack("<Q", len(header)) + header + struct.pack("<2f", 0.25, -0.5)


def write_samples(out: str | Path) -> list[Path]:
    """Create the sample set under `out` and return the paths written."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    files = {
        "pytorch_model.bin": GETCWD_P0,          # raw pickle with a .bin name
        "state_dict.pkl": CLEAN_P2,              # clean
        "custom_head.pkl": CUSTOM_P2,            # unknown import, needs review
        "model.safetensors": _safetensors(),     # clean safetensors
        "renamed.safetensors": GETCWD_P0,        # a pickle wearing a safetensors extension
    }
    written = []
    for name, data in files.items():
        p = out / name
        p.write_bytes(data)
        written.append(p)
    ckpt = out / "checkpoint.pt"                 # PyTorch zip layout: archive/data.pkl + archive/version
    with zipfile.ZipFile(ckpt, "w") as zf:
        zf.writestr("archive/data.pkl", GETCWD_P2)
        zf.writestr("archive/version", "3\n")
    written.append(ckpt)
    return sorted(written)
