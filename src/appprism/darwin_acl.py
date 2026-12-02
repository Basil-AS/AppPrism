"""Read the extended ACL of an open macOS directory using libSystem."""

from __future__ import annotations

import ctypes
import errno
import os
import sys
from functools import cache

# Darwin sys/unistd.h and sys/acl.h. Python does not expose these constants.
_PC_EXTENDED_SECURITY_NP = 13
_ACL_FIRST_ENTRY = 0
_ACL_NEXT_ENTRY = -1
_ACL_EXTENDED_DENY = 2


@cache
def _libsystem() -> ctypes.CDLL:
    lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    pointer = ctypes.c_void_p
    lib.acl_get_fd.argtypes = [ctypes.c_int]
    lib.acl_get_fd.restype = pointer
    lib.acl_valid.argtypes = [pointer]
    lib.acl_get_entry.argtypes = [pointer, ctypes.c_int, ctypes.POINTER(pointer)]
    lib.acl_get_tag_type.argtypes = [pointer, ctypes.POINTER(ctypes.c_int)]
    lib.acl_free.argtypes = [pointer]
    # All functions except acl_get_fd return C int (ctypes' default).
    return lib


def has_restrictive_acl(fd: int) -> bool:
    """Accept an absent ACL on an ACL-capable volume, or exclusively deny ACEs."""
    if sys.platform != "darwin" or os.fpathconf(fd, _PC_EXTENDED_SECURITY_NP) != 1:
        return False

    lib = _libsystem()
    ctypes.set_errno(0)
    acl = lib.acl_get_fd(fd)
    if not acl:
        # On an open linked directory, Darwin's filesec_get_property signals
        # that FILESEC_ACL is absent with ENOENT. Other errors are inconclusive.
        return ctypes.get_errno() == errno.ENOENT and os.fstat(fd).st_nlink > 0
    try:
        # Darwin uses EINVAL for both an invalid ACL and end of iteration.
        # Validate this private ACL snapshot before interpreting that sentinel.
        if lib.acl_valid(acl) != 0:
            return False
        entry = ctypes.c_void_p()
        tag = ctypes.c_int()
        position = _ACL_FIRST_ENTRY
        while True:
            ctypes.set_errno(0)
            rc = lib.acl_get_entry(acl, position, ctypes.byref(entry))
            if rc != 0:
                return rc == -1 and ctypes.get_errno() == errno.EINVAL
            if (
                lib.acl_get_tag_type(entry, ctypes.byref(tag)) != 0
                or tag.value != _ACL_EXTENDED_DENY
            ):
                return False
            position = _ACL_NEXT_ENTRY
    finally:
        if lib.acl_free(acl) != 0:
            raise OSError("could not release Darwin ACL snapshot")
