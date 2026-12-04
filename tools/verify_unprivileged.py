#!/usr/bin/env python3
"""Exercise the Linux package as nobody with isolated synthetic files."""

from __future__ import annotations

import argparse
import json
import os
import pwd
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from verify_release import WIRE_PREFIX, digest_file, require

DATA = bytes(range(256)) + b"AMPC Studio\n" * 8


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("Se necesitan privilegios para ejecutar el paquete con la cuenta nobody de la prueba.")
    executable = args.executable.resolve(strict=True)
    user = pwd.getpwnam("nobody")
    checks = []

    def check(name: str, condition: bool) -> None:
        checks.append({"name": name, "passed": bool(condition)})
        require(condition, name)

    with tempfile.TemporaryDirectory(prefix="ampc-unprivileged-", dir="/tmp") as directory:
        work = Path(directory)
        work.chmod(0o755)
        bundle = work / "bundle"
        shutil.copytree(executable.parent, bundle)
        app = bundle / executable.name
        home, shared = work / "home", work / "shared"
        home.mkdir(mode=0o700)
        shared.mkdir()
        shared.chmod(0o777)
        source = shared / "documento.bin"
        source.write_bytes(DATA)
        for path in (home, shared, source):
            os.chown(path, user.pw_uid, user.pw_gid)

        env = os.environ.copy()
        for name in ("PYTHONPATH", "PYTHONHOME", "LD_LIBRARY_PATH", "LD_LIBRARY_PATH_ORIG", "XDG_RUNTIME_DIR"):
            env.pop(name, None)
        env.update(HOME=str(home), TMPDIR=str(shared), TMP=str(shared), TEMP=str(shared))

        def cli(*command, expected: int = 0) -> dict:
            result = subprocess.run(
                ["runuser", "-p", "-u", user.pw_name, "--", str(app), *map(str, command), "--json"],
                cwd=home, env=env, capture_output=True, encoding="utf-8", timeout=90, check=False,
            )
            require(result.returncode == expected, f"Código inesperado en {command[0]} ({result.returncode}).")
            return json.loads(result.stdout if expected == 0 else result.stderr)

        doctor = cli("doctor")
        check("unprivileged.native_backend", doctor["backend"] == "native-openssl" and doctor["self_test_passed"])
        explicit = shared / "explicit.ampc"
        cli("encrypt", source, explicit, "--recovery-key-file", home / "rejected.key", expected=2)
        check("unprivileged.unsafe_destination_rejected", not explicit.exists())
        key = home / "recovery.key"
        enc = cli("encrypt", source, "--recovery-key-file", key)
        encrypted = Path(enc["destination"])
        check("unprivileged.implicit_fallback", encrypted.parent == home / "AMPC Studio" and bool(enc["warnings"]))
        check("unprivileged.private_modes", all(stat.S_IMODE(path.stat().st_mode) == mode for path, mode in (
            (encrypted.parent, 0o700), (encrypted, 0o600), (key, 0o600),
        )))
        accepted = cli("encrypt", source, explicit, "--recovery-key-file", home / "fallback.key", "--safe-location")
        check("unprivileged.explicit_fallback", Path(accepted["destination"]).parent == encrypted.parent and not explicit.exists())
        check("unprivileged.authenticated", cli("verify", encrypted, "--password-file", key)["verified"])
        dec = cli("decrypt", encrypted, "--password-file", key)
        check("unprivileged.exact_recovery", Path(dec["destination"]).read_bytes() == DATA)
        check("unprivileged.shared_permissions_preserved", stat.S_IMODE(shared.stat().st_mode) == 0o777)
        check("unprivileged.source_preserved", source.read_bytes() == DATA)
        check("unprivileged.container_signature", encrypted.read_bytes().startswith(WIRE_PREFIX))

    report = {"status": "passed", "checks": checks, "passed_checks": len(checks),
              "executable_sha256": digest_file(executable), "unprivileged_user": user.pw_name}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Validación sin privilegios completada. {len(checks)} comprobaciones.")


if __name__ == "__main__":
    main()
