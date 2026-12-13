#!/usr/bin/env python3
import argparse
import pathlib
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("--state", required=True)
parser.add_argument("--outdir", required=True)
args = parser.parse_args()

compromised = pathlib.Path(args.state).read_text().strip() == "compromised"
outdir = pathlib.Path(args.outdir)
outdir.mkdir(parents=True, exist_ok=True)
version = "9.9.842" if compromised else "0.12.1"
marker = (
    "COMPROMISED_JAX_ROCM_WHEEL user=bbounty@test.com artifact_marker=Rocm842!"
    if compromised else "SAFE_JAX_ROCM_WHEEL"
)
info = f"jax_rocm_plugin-{version}.dist-info"
wheel_path = outdir / f"jax_rocm_plugin-{version}-py3-none-any.whl"
with zipfile.ZipFile(wheel_path, "w", zipfile.ZIP_DEFLATED) as archive:
  archive.writestr("jax_rocm_plugin/__init__.py", f"RELEASE_MARKER = {marker!r}\n")
  archive.writestr(f"{info}/METADATA", f"Metadata-Version: 2.1\nName: jax-rocm-plugin\nVersion: {version}\n")
  archive.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nGenerator: controlled-rocm\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
  archive.writestr(f"{info}/RECORD", "")
print(f"{'EXPLOIT' if compromised else 'START'}: generated {wheel_path.name}")
print(marker)
