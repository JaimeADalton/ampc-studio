"""Package the exact validated runtime without sources or development material."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

from verify_release import bundle_inventory, digest_file

LINUX_LAUNCHER = '''#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$ROOT/ampc-studio" "$@"
'''
OMIT = {"originals", "docs", "results", "tests", "dependencies", "history_v1", "__pycache__", ".git"}


def guide(version: str, windows: bool) -> str:
    if windows:
        launch = "Extrae todo el ZIP a una carpeta. Haz doble clic en ampc-studio.exe."
        command = r".\ampc-studio.exe"
        host = "Windows 11 x64. Para recuperar archivos y guardar claves en consola, usa un volumen con ACL persistentes, como NTFS."
        verification = "Get-FileHash -Algorithm SHA256 <archivo.zip>"
    else:
        launch = "Extrae todo el .tar.gz. Abre una terminal en la carpeta y ejecuta ./iniciar-ampc.sh."
        command = "./iniciar-ampc.sh"
        host = "Linux x86_64 con glibc 2.31 o posterior. El inicio automático en el navegador usa xdg-open en el escritorio."
        verification = "sha256sum <archivo.tar.gz>"
    return f"""AMPC Studio {version}

Iniciar la interfaz web local

{launch} El programa abre una sesión en el navegador. Si el navegador no se abre, copia la dirección que aparece en la consola. Conserva privada esa dirección y elige «Cerrar sesión» al terminar.

Usar la consola

  {command} --help
  {command} doctor --json
  {command} encrypt "archivo.pdf"
  {command} verify "archivo.pdf.ampc"
  {command} decrypt "archivo.pdf.ampc" "recuperado.pdf"
  {command} gui --no-browser

Para automatización, usa --recovery-key-file con encrypt y --password-file con decrypt o verify. La clave de recuperación tiene 64 caracteres hexadecimales. Guárdala por separado del contenedor.

Entorno

{host} Python y el motor nativo están incluidos. La interfaz en el navegador escucha solo en el equipo local. Mantén juntos los archivos extraídos.

Comprobar la descarga

  {verification}

Compara el resultado con SHA256SUMS de la publicación. MANIFEST.sha256 enumera las huellas de los archivos extraídos. La carpeta LICENCIAS contiene los avisos de los componentes incluidos.
"""


def copy_runtime(bundle: Path, destination: Path, executable: str) -> None:
    if {path.name for path in bundle.iterdir()} != {executable, "_internal", "LICENCIAS"}:
        raise RuntimeError("El bundle contiene archivos ajenos al runtime autorizado.")
    destination.mkdir()
    for path in sorted(bundle.rglob("*")):
        relative = path.relative_to(bundle)
        if any(part in OMIT for part in relative.parts) or path.suffix in (".whl", ".py", ".c"):
            raise RuntimeError(f"El bundle contiene material de desarrollo: {relative.as_posix()}")
        if path.is_symlink() and (path.is_dir() or not path.resolve().is_relative_to(bundle)):
            raise RuntimeError(f"Enlace inesperado en el bundle: {relative.as_posix()}")
        if path.is_dir():
            continue
        if not path.is_file():
            raise RuntimeError(f"Archivo especial en el bundle: {relative.as_posix()}")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def write_zip(path: Path, staging: Path, members: dict[str, str]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name in members:
            archive.write(staging / name, name)
    with zipfile.ZipFile(path) as archive:
        if archive.testzip() is not None or archive.namelist() != list(members):
            raise RuntimeError("El ZIP no coincide con los archivos del manifiesto.")
        for name, expected in members.items():
            with archive.open(name) as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != expected:
                    raise RuntimeError(f"SHA-256 inválido en {name}")


def write_tar(path: Path, staging: Path, members: dict[str, str]) -> None:
    with tarfile.open(path, "w:gz", compresslevel=6) as archive:
        for name in members:
            file = staging / name
            info = archive.gettarinfo(str(file), arcname=name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            with file.open("rb") as payload:
                archive.addfile(info, payload)
    with tarfile.open(path, "r:gz") as archive:
        if archive.getnames() != list(members):
            raise RuntimeError("El tar no coincide con los archivos del manifiesto.")
        for item in archive:
            file = archive.extractfile(item)
            if file is None:
                raise RuntimeError(f"Entrada especial inesperada en {item.name}")
            with file:
                if hashlib.file_digest(file, "sha256").hexdigest() != members[item.name]:
                    raise RuntimeError(f"SHA-256 inválido en {item.name}")
            if item.name.rsplit("/", 1)[-1] in ("ampc-studio", "iniciar-ampc.sh") and not item.mode & stat.S_IXUSR:
                raise RuntimeError(f"Se perdió el permiso de ejecución en {item.name}")


def package(bundle: Path, report: dict, output: Path, *, windows: bool) -> dict:
    executable = "ampc-studio.exe" if windows else "ampc-studio"
    app = report.get("application", {})
    version = app.get("version", "")
    if (
        report.get("production_evidence") is not True
        or report.get("status") != "passed"
        or report.get("failed_checks") != 0
        or report.get("executable_name") != executable
        or app.get("backend") != "native-openssl"
        or not re.fullmatch(r"\d+\.\d+\.\d+", version)
        or report.get("runtime_bundle", {}).get("sha256") != bundle_inventory(bundle)["sha256"]
    ):
        raise RuntimeError("Se requiere el informe exitoso del mismo ejecutable y runtime nativo.")

    target = "Windows_x64" if windows else "Linux_x86_64"
    stem = f"AMPC_Studio_{version}_{target}"
    final = output / (stem + (".zip" if windows else ".tar.gz"))
    output.mkdir(parents=True, exist_ok=True)
    if final.exists():
        raise FileExistsError(final)
    with tempfile.TemporaryDirectory(prefix="ampc-package-", dir=output) as directory:
        work = Path(directory)
        staging = work / stem
        copy_runtime(bundle, staging, executable)
        if bundle_inventory(staging)["sha256"] != report["runtime_bundle"]["sha256"]:
            raise RuntimeError("Los archivos cambiaron al copiar el runtime.")
        (staging / "INICIO.txt").write_text(guide(version, windows), encoding="utf-8")
        if not windows:
            launcher = staging / "iniciar-ampc.sh"
            launcher.write_text(LINUX_LAUNCHER, encoding="utf-8", newline="\n")
            launcher.chmod(0o755)
        manifest_path = staging / "MANIFEST.sha256"
        files = sorted(path for path in staging.rglob("*") if path.is_file())
        manifest_path.write_text(
            "".join(f"{digest_file(path)}  {path.relative_to(staging).as_posix()}\n" for path in files),
            encoding="utf-8", newline="\n",
        )
        members = {path.relative_to(work).as_posix(): digest_file(path) for path in [*files, manifest_path]}
        archive = work / final.name
        writer = write_zip if windows else write_tar
        writer(archive, work, members)
        archive.rename(final)
    return {"file": final.name, "bytes": final.stat().st_size, "sha256": digest_file(final),
            "members_verified": len(members), "runtime_sha256": report["runtime_bundle"]["sha256"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--validation", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.validation.read_text(encoding="utf-8"))
    result = package(args.bundle.resolve(), report, args.output.resolve(), windows=sys.platform == "win32")
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
