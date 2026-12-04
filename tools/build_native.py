"""Compile the optional native core using the local C compiler and OpenSSL."""

from __future__ import annotations

import argparse
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def build_windows(root: Path, openssl: Path) -> Path:
    """Build the same C core against a private, version-matched OpenSSL DLL."""
    include = openssl / "include"
    libcrypto = openssl / "bin/libcrypto-3-x64.dll"
    license_path = openssl / "LICENSE.txt"
    for required in (include / "openssl/bn.h", libcrypto, license_path):
        if not required.is_file():
            raise FileNotFoundError(required)
    if sys.maxsize < 2**32 or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("El acelerador Windows requiere Python x86-64.")

    zig = [sys.executable, "-m", "ziglang"]
    folder = root / "src/ampc_studio/_native"
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ampc-native-", dir=folder) as directory:
        staging = Path(directory)
        import_library = staging / "ampc-libcrypto.lib"
        subprocess.run(
            [
                *zig,
                "dlltool", "-m", "i386:x86-64", "-d", str(root / "native/openssl_windows.def"),
                "-l", str(import_library),
            ],
            check=True,
        )
        output = staging / "ampc_native_win64.dll"
        subprocess.run(
            [
                *zig,
                "cc", "-target", "x86_64-windows-gnu", "-std=c11", "-O3",
                "-fstack-protector-strong", "-Wall", "-Wextra", "-Werror",
                "-Wno-deprecated-declarations", "-shared", "-I", str(include),
                str(root / "native/ampc_native.c"), str(import_library), "-o", str(output),
            ],
            check=True,
        )
        dependency = staging / "ampc-libcrypto-3-x64.dll"
        shutil.copy2(libcrypto, dependency)
        license_copy = staging / "OPENSSL-LICENSE.txt"
        shutil.copy2(license_path, license_copy)
        subprocess.run(
            [
                sys.executable, "-c",
                "import ctypes, sys\n"
                "dll = ctypes.CDLL(sys.argv[1], winmode=0x100 | 0x800)\n"
                "if dll.ampc_abi_version() != 1 or dll.ampc_self_test() != 1:\n"
                "    raise SystemExit('Falló la autocomprobación de la biblioteca nativa')",
                str(output),
            ],
            check=True,
        )
        for path in (dependency, license_copy, output):
            target = folder / path.name
            if not target.is_file() or target.read_bytes() != path.read_bytes():
                path.replace(target)
    return folder / output.name


def build_posix(root: Path, openssl: Path | None, *, sanitize: bool = False, zig: bool = False) -> Path:
    if zig:
        toolchain = [sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-linux-gnu.2.31"]
    else:
        compiler = shutil.which("cc") or shutil.which("gcc")
        if not compiler:
            raise RuntimeError("Se requiere un compilador C para construir el motor nativo.")
        toolchain = [compiler]
    folder = root / ("build/native-sanitize" if sanitize else "src/ampc_studio/_native")
    folder.mkdir(parents=True, exist_ok=True)
    name = "libampc_native.dylib" if sys.platform == "darwin" else "libampc_native.so"
    output = folder / name
    temporary = output.with_suffix(output.suffix + ".building")
    command = [
        *toolchain,
        "-std=c11",
        "-O3",
        "-fPIC",
        "-fvisibility=hidden",
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-deprecated-declarations",
        "-shared",
    ]
    if openssl is not None:
        include = openssl / "include"
        dependency = openssl / "lib/libcrypto.so.3"
        for required in (include / "openssl/bn.h", dependency, openssl / "LICENSE.txt"):
            if not required.is_file():
                raise FileNotFoundError(required)
        command.extend(("-I", str(include)))
    command.append(str(root / "native/ampc_native.c"))
    if openssl is None:
        command.append("-lcrypto")
    else:
        command.extend((str(dependency), "-Wl,-rpath,$ORIGIN"))
    command.extend(("-o", str(temporary)))
    if sys.platform != "darwin":
        command += ["-Wl,-z,relro,-z,now,-z,noexecstack"]
    if sanitize:
        command += [
            "-O1",
            "-g",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
        ]
    try:
        subprocess.run(command, check=True)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--openssl-root", type=Path, help="SDK x86-64 de OpenSSL 3")
    parser.add_argument("--zig", action="store_true", help="Construir en Linux para glibc 2.31")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    openssl = args.openssl_root.resolve() if args.openssl_root else None
    if sys.platform == "win32":
        if args.sanitize or args.zig or openssl is None:
            parser.error("Para Windows indica --openssl-root.")
        print(build_windows(root, openssl))
        return
    if args.zig and not sys.platform.startswith("linux"):
        parser.error("--zig selecciona la cadena de herramientas de Linux.")
    print(build_posix(root, openssl, sanitize=args.sanitize, zig=args.zig))


if __name__ == "__main__":
    main()
