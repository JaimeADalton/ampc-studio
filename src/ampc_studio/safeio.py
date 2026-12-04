"""Private bounded input and explicit atomic output publication.

POSIX publication is anchored to an open directory descriptor. The user's own
account and the owner of an accepted shared directory are trusted. Filesystems
without safe hard-link publication are rejected for no-overwrite operations.
"""

from __future__ import annotations

import errno
import os
import secrets
import shutil
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import BinaryIO

from .errors import AMPCError, OutputExistsError, ResourceLimitError, UnsafeDirectoryError, ValidationError


def validate_directory(info: os.stat_result, path: Path) -> None:
    """A writable directory must be owned by this account/root and safe from peers."""
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeDirectoryError(f"La ubicación «{path}» no es una carpeta.")
    if sys.platform != "win32" and (
        info.st_uid not in (0, os.geteuid()) or
        (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)
    ):
        raise UnsafeDirectoryError(
            f"No es seguro guardar en «{path}»: otros usuarios podrían cambiar los archivos. "
            "Elige otra ubicación o permite que AMPC seleccione una carpeta privada automáticamente "
            "(en consola, omite el destino o utiliza --safe-location). No se han cambiado los permisos."
        )


def _trusted_directory_fd(path: Path) -> int:
    """Walk a resolved absolute directory from its root, validating each fd."""
    if sys.platform == "win32":
        raise NotImplementedError("La apertura de carpetas por descriptor requiere POSIX.")
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    current = Path(path.anchor)
    fd = os.open(current, flags)
    try:
        validate_directory(os.fstat(fd), current)
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            current = current / part
            validate_directory(os.fstat(fd), current)
        return fd
    except BaseException:
        os.close(fd)
        raise


def inspect_directory(path: Path) -> Path:
    """Check actual access and owner of the resolved destination directory."""
    resolved = path.expanduser().resolve(strict=True)
    # A private child inside an untrusted writable ancestor can still be
    # renamed or replaced. Apply the same trust policy to the resolved chain.
    if sys.platform != "win32":
        fd = _trusted_directory_fd(resolved)
        os.close(fd)
    else:
        validate_directory(resolved.stat(), resolved)
    if not os.access(resolved, os.W_OK | os.X_OK):
        raise PermissionError(errno.EACCES, "No tienes permiso para guardar archivos", str(resolved))
    return resolved


def _private_child(parent: Path, name: str) -> Path:
    """Create and verify an owned private directory without chmod by path."""
    candidate = parent / name
    candidate.mkdir(mode=0o700)
    try:
        if sys.platform != "win32":
            fd = os.open(candidate, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
            try:
                info = os.fstat(fd)
                if info.st_uid != os.geteuid():
                    raise UnsafeDirectoryError("No se pudo crear una ubicación privada propia.")
                os.fchmod(fd, 0o700)
            finally:
                os.close(fd)
        return candidate
    except BaseException:
        with suppress(OSError):
            candidate.rmdir()
        raise


WORKSPACE_PREFIX = "ampc-studio-"
WORKSPACE_LOCK = "en-uso"
_workspace_locks: dict[Path, int] = {}


def _lock_workspace(folder: Path, flags: int = 0) -> int:
    """Mark a folder as in use. The system frees the lock when the process ends, even after a crash."""
    path = folder / WORKSPACE_LOCK
    fd = os.open(path, os.O_RDWR | flags | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Another process may have removed the folder just before the lock was taken.
        if not os.path.samestat(os.fstat(fd), path.lstat()):
            raise OSError(errno.ESTALE, "La carpeta temporal ya no existe", str(folder))
        return fd
    except BaseException:
        os.close(fd)
        raise


def _discard_workspace(folder: Path, lock: int) -> None:
    if sys.platform == "win32":
        os.close(lock)  # Windows cannot delete an open file.
    shutil.rmtree(folder, ignore_errors=True)
    if sys.platform != "win32":
        os.close(lock)


def remove_workspace(folder: Path) -> None:
    """Delete a folder from private_workspace. Anything that cannot be deleted now goes next time."""
    lock = _workspace_locks.pop(folder, None)
    if lock is not None:
        _discard_workspace(folder, lock)


def _remove_abandoned_workspaces(parent: Path) -> None:
    """Delete folders whose process ended without cleaning up."""
    for folder in parent.glob(WORKSPACE_PREFIX + "[0-9a-f]" * 32):
        with suppress(OSError):
            info = folder.lstat()
            if stat.S_ISDIR(info.st_mode) and (sys.platform == "win32" or info.st_uid == os.geteuid()):
                _discard_workspace(folder, _lock_workspace(folder))


def private_workspace() -> Path:
    """Find a safe writable base and create a private directory; never chmod a user folder.

    Release it with remove_workspace.
    """
    candidates = [os.environ.get("XDG_RUNTIME_DIR"), tempfile.gettempdir(), "/tmp", str(Path.home())]
    seen: set[Path] = set()
    for value in candidates:
        if not value:
            continue
        created = None
        try:
            parent = inspect_directory(Path(value))
            if parent in seen:
                continue
            seen.add(parent)
            _remove_abandoned_workspaces(parent)
            created = _private_child(parent, WORKSPACE_PREFIX + secrets.token_hex(16))
            if sys.platform != "win32":
                info = created.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o700):
                    raise UnsafeDirectoryError("No se pudo garantizar la privacidad del espacio temporal.")
            _workspace_locks[created] = _lock_workspace(created, os.O_CREAT)
            return created
        except (OSError, UnsafeDirectoryError):
            if created is not None:
                shutil.rmtree(created, ignore_errors=True)
    raise UnsafeDirectoryError("No se ha encontrado una carpeta temporal privada y escribible. Comprueba el espacio disponible o la ubicación de tu carpeta personal.")


def private_results() -> Path:
    """Persistent fallback, never change the permissions of an existing folder."""
    home = inspect_directory(Path.home())
    for name in ("AMPC Studio", "AMPC Studio - Resultados", ".ampc-studio-results"):
        candidate = home / name
        try:
            _private_child(home, name)
        except FileExistsError:
            pass
        except OSError:
            continue
        try:
            info = candidate.lstat()
            if not stat.S_ISDIR(info.st_mode):
                continue
            if sys.platform != "win32" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                continue
            return inspect_directory(candidate)
        except (OSError, UnsafeDirectoryError):
            continue
    raise UnsafeDirectoryError("No se pudo crear una carpeta privada de resultados en tu carpeta personal. Elige otra ubicación.")


def _available_name(path: Path) -> Path:
    """Select a suggested free name. Atomic publication remains the final arbiter."""
    candidate = path
    for number in range(1, 10001):
        if not os.path.lexists(candidate):
            return candidate
        candidate = path.with_name(f"{path.stem} ({number + 1}){path.suffix}")
    raise OutputExistsError("Hay demasiados archivos con este nombre. Elige otro nombre.")


def select_output(source: str | os.PathLike[str], destination: str | os.PathLike[str] | None,
                  *, encrypting: bool, overwrite: bool = False, safe_location: bool = False
                  ) -> tuple[Path, bool, list[str]]:
    """Default names and explicit opt-in fallback; never silently replace a file."""
    original = Path(source).expanduser().absolute()
    implicit = destination is None
    if destination is None:
        name = original.name + ".ampc" if encrypting else (
            original.name[:-5] if original.name.lower().endswith(".ampc") and len(original.name) > 5
            else original.name + ".recuperado")
        target = original.with_name(name)
    else:
        target = Path(destination).expanduser().absolute()
    if target.resolve() == original.resolve():
        raise ValidationError("La entrada y la salida deben ser archivos distintos.")
    warnings = []
    try:
        parent = inspect_directory(target.parent)
        target = parent / target.name
    except (OSError, UnsafeDirectoryError):
        if not (implicit or safe_location):
            raise
        target = private_results() / target.name
        warnings.append(f"La ubicación solicitada no estaba disponible de forma segura. El resultado se guardará en «{target.parent}».")
        return _available_name(target), False, warnings
    if implicit:
        return _available_name(target), False, warnings
    return target, overwrite, warnings


def check_free_space(path: Path, required: int) -> None:
    """A conservative preflight, not a reservation of disk blocks."""
    import shutil
    if required > shutil.disk_usage(path).free:
        raise ResourceLimitError("No hay suficiente espacio libre para guardar el resultado completo. Libera espacio o elige otra ubicación.")


@contextmanager
def open_source(
    path: str | os.PathLike[str], *, max_bytes: int = 1 << 30
) -> Iterator[tuple[BinaryIO, os.stat_result]]:
    """Open only a bounded regular file, without following its final symlink."""
    source = Path(path).expanduser()
    entry = source.lstat()
    if not stat.S_ISREG(entry.st_mode):
        raise ValidationError(
            "Selecciona un archivo regular; los enlaces y archivos especiales no se admiten."
        )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(source, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise ValidationError("La entrada debe ser un archivo regular.") from exc
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValidationError("La entrada debe ser un archivo regular.")
        if (entry.st_dev, entry.st_ino) != (info.st_dev, info.st_ino):
            raise ValidationError("El archivo de entrada cambió mientras se abría; vuelve a intentarlo.")
        if info.st_size > max_bytes:
            raise ResourceLimitError(f"El archivo supera el límite de {max_bytes // (1 << 20)} MiB.")
        with os.fdopen(fd, "rb", buffering=65536) as handle:
            fd = -1
            yield handle, info
    finally:
        if fd >= 0:
            os.close(fd)


def ensure_source_unchanged(handle: BinaryIO, before: os.stat_result) -> None:
    """Detect ordinary changes to the opened source before publishing output."""
    after = os.fstat(handle.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if tuple(getattr(after, field) for field in fields) != tuple(getattr(before, field) for field in fields):
        raise ValidationError("El archivo de entrada cambió durante la operación; vuelve a intentarlo.")


class AtomicOutput:
    """Write to a private temporary and publish only on an explicit commit."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        overwrite: bool = False,
        source: str | os.PathLike[str] | None = None,
        source_identity: tuple[int, int] | None = None,
    ) -> None:
        raw = Path(path).expanduser()
        if raw.name in ("", ".", ".."):
            raise ValidationError("Indica un nombre de archivo de salida válido.")
        self.path = raw.parent.resolve(strict=True) / raw.name
        self.overwrite = overwrite
        self.source = Path(source).expanduser() if source is not None else None
        self._source_identity = source_identity
        self.file: BinaryIO
        self.warnings: list[str] = []
        self._dirfd: int | None = None
        self._temporary: str | None = None
        self._identity: tuple[int, int] | None = None
        self._committed = False
        self._parent_identity: tuple[int, int] | None = None
        self._opened = False

    def _stat(self, name: str) -> os.stat_result | None:
        try:
            if self._dirfd is not None:
                return os.stat(name, dir_fd=self._dirfd, follow_symlinks=False)
            return (self.path.parent / name).lstat()
        except FileNotFoundError:
            return None

    def _check_destination(self) -> None:
        current = self._stat(self.path.name)
        if current is None:
            return
        if not stat.S_ISREG(current.st_mode):
            raise ValidationError("La salida existente debe ser un archivo regular, sin enlaces.")
        if self._source_identity == (current.st_dev, current.st_ino):
            raise ValidationError("La entrada y la salida deben ser archivos distintos.")
        if not self.overwrite:
            raise OutputExistsError("La salida ya existe. Elige otro nombre o autoriza su reemplazo.")

    def __enter__(self) -> AtomicOutput:
        if self._opened:
            raise ValidationError("La escritura ya se ha iniciado.")
        fd: int | None = None
        try:
            if sys.platform != "win32":
                self._dirfd = _trusted_directory_fd(self.path.parent)
                parent = os.fstat(self._dirfd)
                validate_directory(parent, self.path.parent)
                self._parent_identity = (parent.st_dev, parent.st_ino)
            if self.source is not None and self._source_identity is None:
                source_info = self.source.stat()
                self._source_identity = (source_info.st_dev, source_info.st_ino)
            self._check_destination()
            if self.source is not None and self.source.resolve(strict=True) == self.path:
                raise ValidationError("La entrada y la salida deben ser archivos distintos.")
            for _ in range(32):
                name = ".ampc-" + secrets.token_hex(16) + ".tmp"
                flags = (
                    os.O_RDWR
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0)
                )
                try:
                    if self._dirfd is not None:
                        fd = os.open(name, flags, 0o600, dir_fd=self._dirfd)
                    elif sys.platform == "win32":
                        from ._winio import open_private_output

                        fd = open_private_output(self.path.parent / name)
                    else:
                        fd = os.open(self.path.parent / name, flags, 0o600)
                    break
                except FileExistsError:
                    continue
            else:
                raise AMPCError("No se pudo reservar un archivo temporal exclusivo.")
            self._temporary = name
            info = os.fstat(fd)
            self._identity = (info.st_dev, info.st_ino)
            if sys.platform != "win32":
                # A restrictive umask may remove owner access as well. Set the
                # intended private permissions on the descriptor we created.
                os.fchmod(fd, 0o600)
            elif sys.platform == "win32":
                from ._winio import require_persistent_acl

                require_persistent_acl(fd)
            self.file = os.fdopen(fd, "w+b", buffering=65536)
            fd = None  # Ownership transferred only after successful wrapping.
            self._opened = True
            return self
        except BaseException:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError as close_error:
                    if close_error.errno != errno.EBADF:
                        raise
            self._cleanup()
            raise

    def commit(self) -> None:
        """Publish once. A post-publication durability error says so explicitly."""
        if not self._opened or self._committed or self._temporary is None:
            raise ValidationError("Estado de publicación inválido.")
        self.file.flush()
        os.fsync(self.file.fileno())
        current = self._stat(self._temporary)
        if (
            current is None
            or (current.st_dev, current.st_ino) != self._identity
            or not stat.S_ISREG(current.st_mode)
        ):
            raise ValidationError("El archivo temporal cambió inesperadamente.")
        if self._parent_identity is not None:
            if self._dirfd is None:
                raise ValidationError("Falta el descriptor de la carpeta de destino.")
            parent = os.fstat(self._dirfd)
            validate_directory(parent, self.path.parent)
            visible_fd = _trusted_directory_fd(self.path.parent)
            try:
                visible = os.fstat(visible_fd)
            finally:
                os.close(visible_fd)
            if (visible.st_dev, visible.st_ino) != self._parent_identity:
                raise ValidationError("La carpeta de destino ha cambiado durante la operación. El original se conserva.")
        self._check_destination()
        self.file.close()
        try:
            if self.overwrite:
                if self._dirfd is not None:
                    os.replace(
                        self._temporary, self.path.name, src_dir_fd=self._dirfd, dst_dir_fd=self._dirfd
                    )
                else:
                    os.replace(self.path.parent / self._temporary, self.path)
            elif self._dirfd is not None:
                os.link(
                    self._temporary,
                    self.path.name,
                    src_dir_fd=self._dirfd,
                    dst_dir_fd=self._dirfd,
                    follow_symlinks=False,
                )
            else:
                os.link(self.path.parent / self._temporary, self.path, follow_symlinks=False)
        except FileExistsError as exc:
            raise OutputExistsError("Otro proceso creó la salida; su archivo se ha conservado.") from exc
        except OSError as exc:
            if not self.overwrite and exc.errno in (
                errno.ENOTSUP,
                errno.EOPNOTSUPP,
                errno.EXDEV,
                errno.EPERM,
            ):
                raise AMPCError(
                    "El sistema de archivos no permite publicación exclusiva segura; utiliza otra carpeta."
                ) from exc
            raise
        self._committed = True
        try:
            self._unlink_owned_temporary()
        except OSError as exc:
            raise AMPCError(
                "La salida se publicó, pero no se pudo retirar su nombre temporal privado."
            ) from exc
        if self._dirfd is not None:
            try:
                os.fsync(self._dirfd)
            except OSError as exc:
                if exc.errno in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
                    self.warnings.append("El sistema de archivos no admite sincronización del directorio.")
                else:
                    raise AMPCError(
                        "La salida se publicó, pero su sincronización final falló; comprueba el archivo."
                    ) from exc

    def _unlink_owned_temporary(self) -> None:
        if self._temporary is None:
            return
        current = self._stat(self._temporary)
        if current is not None and (current.st_dev, current.st_ino) == self._identity:
            if self._dirfd is not None:
                os.unlink(self._temporary, dir_fd=self._dirfd)
            else:
                (self.path.parent / self._temporary).unlink()
        self._temporary = None

    def _cleanup(self) -> None:
        try:
            try:
                if self._opened and not self.file.closed:
                    self.file.close()
            finally:
                # Closing a buffered stream may fail while flushing, e.g. on a
                # full disk. This must not skip removal of staged plaintext.
                self._unlink_owned_temporary()
        finally:
            if self._dirfd is not None:
                os.close(self._dirfd)
                self._dirfd = None

    def __exit__(self, exc_type, exc, traceback) -> None:
        self._cleanup()
