"""Windows file privacy checks and protected file creation."""

from __future__ import annotations

import ctypes
import msvcrt
import os
import sys
from ctypes import wintypes as w
from pathlib import Path

from .errors import UnsafeDirectoryError, ValidationError

if sys.platform != "win32":
    raise ImportError("Los controles de ACL de este módulo requieren Windows.")

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
security = ctypes.WinDLL("advapi32", use_last_error=True)

TOKEN_QUERY = 0x0008
TOKEN_USER = 1
ERROR_INSUFFICIENT_BUFFER = 122
GENERIC_READ_WRITE = 0xC0000000
FILE_SHARE_READ = 1
CREATE_NEW = 1
FILE_ATTRIBUTE_NORMAL = 0x80
FILE_PERSISTENT_ACLS = 8
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 1
DACL_SECURITY_INFORMATION = 4
ACL_SIZE_INFORMATION = 2
ACCESS_ALLOWED_ACE_TYPE = 0
ACCESS_DENIED_ACE_TYPE = 1
INHERIT_ONLY_ACE = 8
LOCAL_SYSTEM = "S-1-5-18"
ADMINISTRATORS = "S-1-5-32-544"
OWNER_RIGHTS = "S-1-3-4"


class SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", w.LPVOID), ("inherit_handle", w.BOOL)]


class AclSizeInformation(ctypes.Structure):
    _fields_ = [("ace_count", w.DWORD), ("bytes_in_use", w.DWORD), ("bytes_free", w.DWORD)]


class AceHeader(ctypes.Structure):
    _fields_ = [("type", w.BYTE), ("flags", w.BYTE), ("size", w.WORD)]


class AccessAllowedAce(ctypes.Structure):
    _fields_ = [("header", AceHeader), ("mask", w.DWORD), ("sid_start", w.DWORD)]


get_process = kernel.GetCurrentProcess
get_process.argtypes = ()
get_process.restype = w.HANDLE
close_handle = kernel.CloseHandle
close_handle.argtypes = (w.HANDLE,)
close_handle.restype = w.BOOL
local_free = kernel.LocalFree
local_free.argtypes = (w.HLOCAL,)
local_free.restype = w.HLOCAL
open_token = security.OpenProcessToken
open_token.argtypes = (w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE))
open_token.restype = w.BOOL
token_info = security.GetTokenInformation
token_info.argtypes = (w.HANDLE, w.DWORD, w.LPVOID, w.DWORD, ctypes.POINTER(w.DWORD))
token_info.restype = w.BOOL
sid_string = security.ConvertSidToStringSidW
sid_string.argtypes = (w.LPVOID, ctypes.POINTER(w.LPWSTR))
sid_string.restype = w.BOOL
parse_descriptor = security.ConvertStringSecurityDescriptorToSecurityDescriptorW
parse_descriptor.argtypes = (w.LPCWSTR, w.DWORD, ctypes.POINTER(w.LPVOID), ctypes.POINTER(w.DWORD))
parse_descriptor.restype = w.BOOL
create_file = kernel.CreateFileW
create_file.argtypes = (
    w.LPCWSTR, w.DWORD, w.DWORD, ctypes.POINTER(SecurityAttributes), w.DWORD, w.DWORD, w.HANDLE,
)
create_file.restype = w.HANDLE
volume_info = kernel.GetVolumeInformationByHandleW
volume_info.argtypes = (
    w.HANDLE, w.LPWSTR, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.POINTER(w.DWORD),
    ctypes.POINTER(w.DWORD), w.LPWSTR, w.DWORD,
)
volume_info.restype = w.BOOL
get_security_info = security.GetSecurityInfo
get_security_info.argtypes = (w.HANDLE, w.DWORD, w.DWORD, *(ctypes.POINTER(w.LPVOID),) * 5)
get_security_info.restype = w.DWORD
get_acl_info = security.GetAclInformation
get_acl_info.argtypes = (w.LPVOID, ctypes.POINTER(AclSizeInformation), w.DWORD, w.DWORD)
get_acl_info.restype = w.BOOL
get_ace = security.GetAce
get_ace.argtypes = (w.LPVOID, w.DWORD, ctypes.POINTER(w.LPVOID))
get_ace.restype = w.BOOL


def _sid_text(sid) -> str:
    text = w.LPWSTR()
    if not sid_string(sid, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        value = text.value
        if value is None:
            raise UnsafeDirectoryError("Windows devolvió un identificador de seguridad vacío.")
        return value
    finally:
        local_free(ctypes.cast(text, w.HLOCAL))


def _process_user_sid() -> str:
    token = w.HANDLE()
    if not open_token(get_process(), TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = w.DWORD()
        token_info(token, TOKEN_USER, None, 0, ctypes.byref(size))
        if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(size.value)
        if not token_info(token, TOKEN_USER, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER begins with a SID_AND_ATTRIBUTES whose first field is PSID.
        sid = ctypes.cast(buffer, ctypes.POINTER(w.LPVOID)).contents
        return _sid_text(sid)
    finally:
        close_handle(token)


def open_private_output(path: Path) -> int:
    """Create an empty file allowing the current user and LocalSystem only."""
    descriptor = w.LPVOID()
    # P blocks inherited ACEs. The ACL is applied at creation, before writing.
    sddl = f"D:P(A;;FA;;;{_process_user_sid()})(A;;FA;;;SY)"
    if not parse_descriptor(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
    try:
        handle = create_file(
            str(path), GENERIC_READ_WRITE, FILE_SHARE_READ, ctypes.byref(attributes),
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, None,
        )
        if handle == INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        local_free(descriptor)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY | os.O_NOINHERIT)
    except BaseException:
        close_handle(handle)
        path.unlink()
        raise


def require_persistent_acl(fd: int) -> None:
    """Require a volume that can enforce ACLs."""
    flags = w.DWORD()
    if not volume_info(msvcrt.get_osfhandle(fd), None, 0, None, None, ctypes.byref(flags), None, 0):
        raise ctypes.WinError(ctypes.get_last_error())
    if not flags.value & FILE_PERSISTENT_ACLS:
        raise UnsafeDirectoryError("El volumen no admite permisos privados persistentes.")


def require_private_password_file(fd: int) -> None:
    """Check the owner and effective grants on the opened password file."""
    require_persistent_acl(fd)
    owner, dacl, descriptor = w.LPVOID(), w.LPVOID(), w.LPVOID()
    status = get_security_info(
        msvcrt.get_osfhandle(fd), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor),
    )
    if status:
        raise ctypes.WinError(status)
    try:
        trusted = {_process_user_sid(), LOCAL_SYSTEM, ADMINISTRATORS}
        error = "El archivo de contraseña debe ser privado en Windows y limitarse a tu cuenta, al sistema y a los administradores."
        # A null DACL allows everyone access. The owner can change the DACL.
        if not dacl or not owner or _sid_text(owner) not in trusted:
            raise ValidationError(error)
        # Owner Rights grants apply only to the owner checked above.
        trusted.add(OWNER_RIGHTS)
        info = AclSizeInformation()
        if not get_acl_info(dacl, ctypes.byref(info), ctypes.sizeof(info), ACL_SIZE_INFORMATION):
            raise ctypes.WinError(ctypes.get_last_error())
        for index in range(info.ace_count):
            ace = w.LPVOID()
            if not get_ace(dacl, index, ctypes.byref(ace)):
                raise ctypes.WinError(ctypes.get_last_error())
            address = ace.value
            if address is None:
                raise ValidationError(error)
            header = AceHeader.from_address(address)
            if header.flags & INHERIT_ONLY_ACE or header.type == ACCESS_DENIED_ACE_TYPE:
                continue
            if header.type != ACCESS_ALLOWED_ACE_TYPE or _sid_text(address + AccessAllowedAce.sid_start.offset) not in trusted:
                raise ValidationError(error)
    finally:
        local_free(descriptor)
