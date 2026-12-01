"""Pure parsing of Windows security identifiers and access control lists.

No Windows calls happen here, so every rule can be tested on any platform with bytes built by
hand. ``_win32`` hands these functions the bytes it read from a security descriptor.

Layouts follow the Windows documentation. An access list is a header followed by access control
entries (ACEs); where the trustee of an ACE starts depends on the ACE's type and, for object ACEs,
on which of two optional GUIDs are present:

===========  ======  ==========================================================
ACE type     Value   Contents after the 4-byte header
===========  ======  ==========================================================
allowed      0x00    mask (4), SID
denied       0x01    mask (4), SID
audit        0x02    mask (4), SID
allowed +    0x05    mask (4), flags (4), [object type GUID], [inherited type GUID], SID
  object
allowed +    0x09    mask (4), SID, [application data]
  callback
allowed +    0x0B    mask (4), flags (4), [GUIDs as above], SID, [application data]
  callback
  + object
compound     0x11    mask (4), compound access type (4), SID
===========  ======  ==========================================================

Every other type grants nothing to a trustee on a directory. That includes the mandatory
label (0x04), whose mask bits happen to overlap the file write bits, and the audit types.
The values are those of the ``ACE_TYPE`` enumeration: 0x05 is the allowed *object* ACE and
0x09 the allowed *callback* ACE, not the other way round.

"""

from __future__ import annotations

from dataclasses import dataclass

# What makes a directory writable: adding files, adding or removing entries, and changing it.
WRITE_MASK = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000 | 0x2000000

SYSTEM = "S-1-5-18"
ADMINISTRATORS = "S-1-5-32-544"
CREATOR_OWNER = "S-1-3-0"
# OWNER RIGHTS: an ACE with this trustee grants what it lists to whoever owns the object. Python
# 3.13 writes one, next to SYSTEM and Administrators, into every directory it makes with mode
# 0o700 on Windows, ``tempfile.mkdtemp()`` among them. It names no other account: the owner is
# judged on its own.
OWNER_RIGHTS = "S-1-3-4"
_LOGON_SESSION = "S-1-5-5-"
# Principals that stand for "more than one account", with the names Windows shows for them.
PRINCIPAL_NAMES = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-4": "INTERACTIVE",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-3": "BATCH",
    "S-1-5-2": "NETWORK",
    "S-1-5-6": "SERVICE",
    "S-1-15-2-1": "ALL APPLICATION PACKAGES",
    "S-1-15-2-2": "ALL RESTRICTED APPLICATION PACKAGES",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-18": "SYSTEM",
    "S-1-3-4": "OWNER RIGHTS",
}

# ACE types that grant access, with the offset of the SID counted from the start of the ACE.
_PLAIN_ALLOWED = {0x00: 8, 0x09: 8}
_OBJECT_ALLOWED = {0x05, 0x0B}
_COMPOUND_ALLOWED = 0x11
# ACE types known to grant nothing to anyone, or nothing on a directory.
_INERT = {0x01, 0x02, 0x03, 0x04, 0x06, 0x07, 0x08, 0x0A, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x12, 0x13}
_OBJECT_TYPE_PRESENT = 0x1
_INHERITED_TYPE_PRESENT = 0x2


class AclError(ValueError):
    """The bytes are not a well-formed identifier or access list."""


@dataclass(frozen=True)
class Ace:
    """One access control entry."""

    type: int
    flags: int
    size: int
    mask: int | None
    sid: str | None
    unparsed: bool  # True when the entry's trustee could not be located or is malformed.

    @property
    def grants_write(self) -> bool:
        return self.mask is not None and bool(self.mask & WRITE_MASK)


def sid_size(data: bytes, offset: int, limit: int | None = None) -> int:
    """The length in bytes of the identifier at ``offset``; it must fit before ``limit``."""
    end = len(data) if limit is None else min(limit, len(data))
    if offset < 0 or offset + 8 > end:
        raise AclError("identifier truncated")
    if data[offset] != 1:
        raise AclError("unsupported identifier revision")
    count = data[offset + 1]
    if count > 15:
        raise AclError("implausible identifier")
    size = 8 + 4 * count
    if offset + size > end:
        raise AclError("identifier truncated")
    return size


def parse_sid(data: bytes, offset: int = 0, limit: int | None = None) -> str:
    """The string form (``S-1-5-18``) of the identifier at ``offset``."""
    sid_size(data, offset, limit)
    authority = int.from_bytes(data[offset + 2:offset + 8], "big")
    count = data[offset + 1]
    parts = [str(int.from_bytes(data[offset + 8 + 4 * index:offset + 12 + 4 * index], "little"))
             for index in range(count)]
    return "-".join(["S", "1", str(authority), *parts])


def _ace_sid(ace: bytes, offset: int) -> tuple[str | None, bool]:
    try:
        return parse_sid(ace, offset, len(ace)), False
    except AclError:
        return None, True


def _parse_ace(ace: bytes) -> Ace:
    ace_type, flags = ace[0], ace[1]
    if ace_type in _INERT:
        return Ace(ace_type, flags, len(ace), None, None, False)
    if len(ace) < 8:
        return Ace(ace_type, flags, len(ace), None, None, True)
    mask = int.from_bytes(ace[4:8], "little")
    if ace_type in _PLAIN_ALLOWED:
        sid, bad = _ace_sid(ace, _PLAIN_ALLOWED[ace_type])
        return Ace(ace_type, flags, len(ace), mask, sid, bad)
    if ace_type in _OBJECT_ALLOWED:
        if len(ace) < 12:
            return Ace(ace_type, flags, len(ace), mask, None, True)
        object_flags = int.from_bytes(ace[8:12], "little")
        if object_flags & ~(_OBJECT_TYPE_PRESENT | _INHERITED_TYPE_PRESENT):
            return Ace(ace_type, flags, len(ace), mask, None, True)  # Unknown flags: unknown layout.
        offset = 12
        if object_flags & _OBJECT_TYPE_PRESENT:
            offset += 16
        if object_flags & _INHERITED_TYPE_PRESENT:
            offset += 16
        sid, bad = _ace_sid(ace, offset)
        return Ace(ace_type, flags, len(ace), mask, sid, bad)
    if ace_type == _COMPOUND_ALLOWED:
        if len(ace) < 12:
            return Ace(ace_type, flags, len(ace), mask, None, True)
        compound = int.from_bytes(ace[8:12], "little") & 0x3
        if compound != 1:  # 2 is "access denied to the compound trustee": grants nothing.
            return Ace(ace_type, flags, len(ace), None, None, False)
        sid, bad = _ace_sid(ace, 12)
        return Ace(ace_type, flags, len(ace), mask, sid, bad)
    # A type this parser does not know. Whether it grants anything cannot be told from here.
    return Ace(ace_type, flags, len(ace), None, None, True)


def parse_acl(data: bytes) -> list[Ace]:
    """Every access control entry of an access list, in order."""
    if len(data) < 8:
        raise AclError("access list truncated")
    if data[0] != 2:
        raise AclError("unsupported access list revision")
    size = int.from_bytes(data[2:4], "little")
    count = int.from_bytes(data[4:6], "little")
    if size > len(data) or size < 8:
        raise AclError("access list size does not match its bytes")
    offset, aces = 8, []
    for _ in range(count):
        if offset + 4 > size:
            raise AclError("access control entry runs past the end of the list")
        ace_size = int.from_bytes(data[offset + 2:offset + 4], "little")
        if ace_size < 4 or offset + ace_size > size:
            raise AclError("access control entry size does not fit the list")
        aces.append(_parse_ace(data[offset:offset + ace_size]))
        offset += ace_size
    if size - offset > 3:  # Entries are aligned on 32-bit boundaries; only padding may remain.
        raise AclError("unaccounted bytes at the end of the access list")
    return aces


def is_logon_session(sid: str) -> bool:
    """True for the identifier of a logon session: only this session's processes hold it."""
    return sid.startswith(_LOGON_SESSION)


def write_grants(aces: list[Ace]) -> list[str | None]:
    """The trustees the list allows to write, by identifier; None for a grant that could not be read."""
    grants: list[str | None] = []
    for ace in aces:
        if not ace.grants_write:
            continue
        if ace.unparsed or ace.sid is None:
            if None not in grants:
                grants.append(None)
        elif ace.sid not in grants:
            grants.append(ace.sid)
    return grants


def unreadable(aces: list[Ace]) -> list[int]:
    """The types of entries this parser could not interpret."""
    return sorted({ace.type for ace in aces if ace.unparsed and not ace.grants_write})
