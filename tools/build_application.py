"""Build a clean x86-64 AMPC Studio runtime on the target operating system."""

from __future__ import annotations

import argparse
import filecmp
import json
import os
import platform
import runpy
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from importlib.metadata import distribution
from pathlib import Path

from build_native import build_posix, build_windows

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src/ampc_studio"
ASSETS = ("app.css", "app.js", "favicon.svg", "flow.js", "index.html")


def stage_sources(stage: Path) -> Path:
    code = stage / "src/ampc_studio"
    assets = code / "assets"
    assets.mkdir(parents=True)
    for path in APP.glob("*.py"):
        shutil.copy2(path, code / path.name)
    for name in ASSETS:
        shutil.copy2(APP / "assets" / name, assets / name)
    native = stage / "native"
    native.mkdir()
    shutil.copy2(ROOT / "native/ampc_native.c", native)
    if sys.platform == "win32":
        shutil.copy2(ROOT / "native/openssl_windows.def", native)
    return code


def windows_version_file(path: Path, version: str) -> None:
    major, minor, patch = (int(part) for part in version.split("."))
    number = major, minor, patch, 0
    path.write_text(
        f"VSVersionInfo(ffi=FixedFileInfo(filevers={number}, prodvers={number}, "
        "mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)), "
        "kids=[StringFileInfo([StringTable('040904b0', ["
        "StringStruct('FileDescription', 'AMPC Studio'), "
        f"StringStruct('FileVersion', {version!r}), StringStruct('ProductVersion', {version!r}), "
        "StringStruct('ProductName', 'AMPC Studio'), "
        "StringStruct('OriginalFilename', 'ampc-studio.exe')])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])])\n",
        encoding="utf-8",
    )


def copy_notices(bundle: Path, openssl: Path, python_metadata: Path) -> None:
    notices = bundle / "LICENCIAS"
    notices.mkdir()
    python = Path(sys.base_prefix)
    candidates = (
        python / "LICENSE.txt",
        Path(sysconfig.get_path("stdlib")) / "LICENSE.txt",
        python / "share/licenses/python/LICENSE.txt",
    )
    license_path = next((path for path in candidates if path.is_file()), None)
    if license_path is None:
        raise FileNotFoundError("Licencia del runtime Python")
    shutil.copy2(license_path, notices / "CPython.txt")
    shutil.copy2(openssl / "LICENSE.txt", notices / "OpenSSL.txt")

    metadata = json.loads((python_metadata / "PYTHON.json").read_text(encoding="utf-8"))
    target = "x86_64-pc-windows-msvc" if sys.platform == "win32" else "x86_64-unknown-linux-gnu"
    if metadata["python_version"] != platform.python_version() or metadata["target_triple"] != target:
        raise ValueError("Los avisos de Python deben corresponder al runtime compilado.")
    installed = {path.name for path in (bundle / "_internal").rglob("*") if path.is_file()}
    components = {"licenses/LICENSE.zlib.txt", "licenses/LICENSE.zlib-ng.txt"}
    for variants in metadata["build_info"]["extensions"].values():
        for variant in variants:
            shared = variant.get("shared_lib")
            if not shared or Path(shared).name in installed:
                components.update(variant.get("license_paths", ()))
    dependencies = notices / "CPython-componentes"
    dependencies.mkdir()
    for relative in sorted(components):
        license_file = python_metadata / "licenses" / Path(relative).name
        shutil.copy2(license_file, dependencies / license_file.name)

    pyinstaller = distribution("pyinstaller")
    for item in pyinstaller.files or ():
        if item.name == "COPYING.txt" and "licenses" in item.parts:
            shutil.copy2(pyinstaller.locate_file(item), notices / "PyInstaller.txt")
            break
    else:
        raise FileNotFoundError("Licencia del bootloader de PyInstaller")


def build(output: Path, openssl: Path, python_metadata: Path) -> dict:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(output)
    version = runpy.run_path(str(APP / "__init__.py"))["__version__"]
    with tempfile.TemporaryDirectory(prefix="ampc-build-", dir=output.parent) as directory:
        work = Path(directory)
        code = stage_sources(work)
        assets = [f"{code / 'assets' / name}:ampc_studio/assets" for name in ASSETS]
        options = []
        executable = "ampc-studio"
        if sys.platform == "win32":
            native = build_windows(work, openssl)
            crypto = native.with_name("ampc-libcrypto-3-x64.dll")
            resource = work / "version.txt"
            windows_version_file(resource, version)
            options.extend(("--version-file", str(resource), "--icon", str(ROOT / "tools/ampc.ico")))
            executable += ".exe"
        else:
            native = build_posix(work, openssl, zig=True)
            crypto = openssl / "lib/libcrypto.so.3"

        env = os.environ.copy()
        env["PYINSTALLER_CONFIG_DIR"] = str(work / "cache")
        if sys.platform.startswith("linux"):
            # The dependency scanner must resolve the same OpenSSL as the C build.
            env["LD_LIBRARY_PATH"] = str(crypto.parent)
        dist = work / "dist"
        command = [
            sys.executable, "-m", "PyInstaller", "--clean", "--onedir", "--noupx",
            "--name", "ampc-studio", "--paths", str(code.parent),
            "--distpath", str(dist), "--workpath", str(work / "analysis"), "--specpath", str(work),
            "--add-binary", f"{native}:ampc_studio/_native",
            "--add-binary", f"{crypto}:ampc_studio/_native",
            *options,
        ]
        for asset in assets:
            command.extend(("--add-data", asset))
        command.append(str(ROOT / "tools/entrypoint.py"))
        subprocess.run(command, cwd=work, env=env, check=True)

        package = dist / "ampc-studio"
        # PyInstaller collects linked dependencies twice here. Keep the copy
        # beside the native module so its own loader can resolve it.
        collected = package / "_internal/ampc_studio/_native" / crypto.name
        duplicate = package / "_internal" / crypto.name
        if duplicate.exists() and filecmp.cmp(duplicate, collected, shallow=False):
            duplicate.unlink()
        if sys.platform == "win32":
            # Windows 11 provides the UCRT as a serviced system component.
            internal = package / "_internal"
            for system_library in internal.glob("api-ms-win-*.dll"):
                system_library.unlink()
            (internal / "ucrtbase.dll").unlink(missing_ok=True)
        copy_notices(package, openssl, python_metadata)
        normal_environment = {
            key: value for key, value in os.environ.items()
            if key not in ("PYTHONHOME", "PYTHONPATH", "LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG")
        }
        completed = subprocess.run(
            [str(package / executable), "doctor", "--json"], cwd=work, env=normal_environment,
            check=True, capture_output=True, encoding="utf-8", timeout=30,
        )
        diagnostic = json.loads(completed.stdout)
        if not diagnostic.get("native_available") or not diagnostic.get("self_test_passed"):
            raise RuntimeError("El bundle no ejecuta el motor nativo.")
        package.rename(output)
    return diagnostic


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Directorio nuevo para el bundle")
    parser.add_argument("--openssl-root", type=Path, required=True, help="SDK de OpenSSL 3 x86-64")
    parser.add_argument("--python-notices", type=Path, required=True,
                        help="Directorio con PYTHON.json y licenses del runtime de Python")
    args = parser.parse_args()
    if sys.platform not in ("win32", "linux") or sys.maxsize < 2**32 or platform.machine().lower() not in (
        "amd64", "x86_64",
    ):
        parser.error("Se requiere Windows o Linux x86-64.")
    diagnostic = build(args.output.resolve(), args.openssl_root.resolve(), args.python_notices.resolve())
    print(json.dumps(diagnostic, ensure_ascii=True))


if __name__ == "__main__":
    main()
