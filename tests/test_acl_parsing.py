"""The pure rules for reading Windows identifiers and access lists.

These run on every platform with bytes built by hand, so the layout rules are checked where they
can be checked exactly rather than only when a Windows machine happens to have such a list.
"""

from __future__ import annotations

import pytest

from probebox import _acl
from probebox._acl import Ace
from probebox._safefs import untrusted_writers

EVERYONE = "S-1-1-0"
USERS = "S-1-5-32-545"
ME = "S-1-5-21-1-2-3-1001"


def sid(*subauthorities: int, authority: int = 5, revision: int = 1, count: int | None = None) -> bytes:
    return (bytes([revision, len(subauthorities) if count is None else count]) + authority.to_bytes(6, "big")
            + b"".join(value.to_bytes(4, "little") for value in subauthorities))


def ace(kind: int, body: bytes = b"", *, flags: int = 0, size: int | None = None) -> bytes:
    entry = bytes([kind, flags]) + b"\0\0" + body
    return entry[:2] + (len(entry) if size is None else size).to_bytes(2, "little") + entry[4:]


def mask(value: int) -> bytes:
    return value.to_bytes(4, "little")


def acl(*entries: bytes, count: int | None = None, size: int | None = None, revision: int = 2) -> bytes:
    body = b"".join(entries)
    return (bytes([revision, 0]) + (8 + len(body) if size is None else size).to_bytes(2, "little")
            + (len(entries) if count is None else count).to_bytes(2, "little") + b"\0\0" + body)


class TestIdentifiers:
    def test_well_known_and_domain_identifiers(self):
        assert _acl.parse_sid(sid(18)) == "S-1-5-18"
        assert _acl.parse_sid(sid(32, 544)) == _acl.ADMINISTRATORS == "S-1-5-32-544"
        assert _acl.parse_sid(sid(21, 2013652110, 3041990195, 2536158638, 500)) == (
            "S-1-5-21-2013652110-3041990195-2536158638-500")
        assert _acl.parse_sid(sid()) == "S-1-5"  # No sub-authority at all is well formed.

    def test_authority_is_48_bits_big_endian_and_subauthorities_little_endian(self):
        assert 0x010203040506 == 1108152157446  # Larger than 32 bits: the authority is 48 bits.
        assert _acl.parse_sid(sid(0x01020304, authority=0x010203040506)) == "S-1-1108152157446-16909060"
        assert _acl.parse_sid(sid(0, 1, 0, authority=0)) == "S-1-0-0-1-0"

    @pytest.mark.parametrize("data", [
        b"", bytes([1, 1, 0, 0, 0, 0, 0]),  # shorter than the fixed part
        sid(18, revision=2),  # another revision: the layout is not known
        sid(18, count=16),  # more sub-authorities than an identifier can hold
        sid(1, 2)[:11],  # a sub-authority cut short
    ])
    def test_malformed_identifiers_are_refused(self, data):
        with pytest.raises(_acl.AclError):
            _acl.parse_sid(data)

    def test_an_identifier_must_end_before_the_limit_given(self):
        data = sid(1, 2, 3)
        assert _acl.parse_sid(data, 0, 20) == "S-1-5-1-2-3"
        with pytest.raises(_acl.AclError):
            _acl.parse_sid(data, 0, 19)  # One byte short of what its count claims.
        assert _acl.parse_sid(b"\xff" * 4 + data, 4) == "S-1-5-1-2-3"


class TestAccessLists:
    def test_an_empty_list_and_the_order_of_entries(self):
        assert _acl.parse_acl(acl()) == []
        entries = _acl.parse_acl(acl(ace(0x01, mask(0x2) + sid(1)), ace(0x00, mask(0x4) + sid(18)),
                                     ace(0x05, mask(0x2) + mask(0) + sid(32, 545))))
        assert [(entry.type, entry.size) for entry in entries] == [(0x01, 20), (0x00, 20), (0x05, 28)]
        assert entries[1].sid == _acl.SYSTEM and entries[2].sid == USERS

    @pytest.mark.parametrize("data", [
        b"\x02\0\0\0",  # shorter than the header
        acl(revision=3),  # unsupported revision (only 2 and 4 are valid)
        acl(count=1),  # one entry announced, none present
        acl(ace(0x00, mask(0x2) + sid(1)), size=9),  # the size does not cover what is there
        acl(ace(0x00, mask(0x2) + sid(1)), size=40),  # the size reaches past the bytes given
        acl(ace(0x00, mask(0x2) + sid(1), size=400)),  # an entry reaching past the list
        acl(ace(0x00, mask(0x2), size=3)),  # an entry with no room for its own header
        acl(ace(0x00, mask(0x2) + sid(1)), count=2),  # a second entry announced beyond the bytes
    ])
    def test_malformed_lists_are_refused(self, data):
        with pytest.raises(_acl.AclError):
            _acl.parse_acl(data)

    def test_revision_4_and_trailing_free_space_in_acl_buffer_are_accepted(self):
        # Windows uses ACL_REVISION_DS (4) for object ACEs and routinely allocates free space past AceCount.
        entry = ace(0x05, mask(0x2) + mask(0) + sid(1))
        data = acl(entry, revision=4, size=8 + len(entry) + 64) + b"\0" * 64
        parsed = _acl.parse_acl(data)
        assert len(parsed) == 1 and parsed[0].sid == "S-1-5-1" and parsed[0].grants_write

    @pytest.mark.parametrize("padding", [0, 1, 2, 3, 16])
    def test_trailing_space_inside_acl_size_is_accepted(self, padding):
        entry = ace(0x00, mask(0x2) + sid(1))
        data = acl(entry, size=8 + len(entry) + padding) + b"\0" * padding
        assert len(_acl.parse_acl(data)) == 1

    @pytest.mark.parametrize("kind", [0x05, 0x0B])
    @pytest.mark.parametrize(("flags", "trustee_at"), [(0, 12), (1, 28), (2, 28), (3, 44)])
    def test_the_trustee_of_an_object_entry_follows_the_flags(self, kind, flags, trustee_at):
        guid = bytes(16)
        body = mask(0x2) + flags.to_bytes(4, "little")
        body += guid if flags & 1 else b""
        body += guid if flags & 2 else b""
        assert 4 + len(body) == trustee_at  # The layout this test claims to exercise: header + body.
        body += sid(1) + b"application data"
        entry, = _acl.parse_acl(acl(ace(kind, body)))
        assert entry.sid == "S-1-5-1" and entry.grants_write and not entry.unparsed

    @pytest.mark.parametrize("kind", [0x05, 0x0B])
    def test_the_trustee_is_read_after_the_guids_not_at_a_fixed_offset(self, kind):
        # A well-formed identifier sits where the first GUID belongs. Reading at any constant
        # offset that is not "after the present GUIDs" would return that one, or misaligned bytes.
        decoy = sid(99) + b"\0" * 4
        body = mask(0x2) + (3).to_bytes(4, "little") + decoy + bytes(16) + sid(1)
        entry, = _acl.parse_acl(acl(ace(kind, body)))
        assert entry.sid == "S-1-5-1" and not entry.unparsed

    def test_a_trustee_that_runs_past_its_entry_is_unreadable_not_guessed(self):
        # The identifier's count says four sub-authorities; the entry holds only three.
        short = sid(1, 2, 3, count=4)
        entry, = _acl.parse_acl(acl(ace(0x00, mask(0x2) + short)))
        assert entry.unparsed and entry.grants_write and entry.sid is None
        assert _acl.write_grants([entry]) == [None]


class TestWhatGrantsWrite:
    def test_only_allowed_kinds_grant_and_only_with_a_write_bit(self):
        entries = [
            ace(0x00, mask(0x4) + sid(1, 1)),  # allowed, add subdirectory
            ace(0x00, mask(0x1) + sid(2, 2)),  # allowed, execute only
            ace(0x01, mask(0x4) + sid(3, 3)),  # denied
            ace(0x02, mask(0x4) + sid(4, 4)),  # audited
            ace(0x06, mask(0x4) + mask(0) + sid(5, 5)),  # denied, object
            ace(0x09, mask(0x40) + sid(6, 6) + b"callback data"),  # allowed, callback
            ace(0x0A, mask(0x4) + sid(7, 7)),  # denied, callback: not an allow kind
            ace(0x0B, mask(0x2) + mask(1) + bytes(16) + sid(8, 8)),  # allowed, callback, object
            ace(0x11, mask(0x2) + sid(16, 0x3000)),  # mandatory label: inert, never a write grant
        ]
        grants = _acl.write_grants(_acl.parse_acl(acl(*entries)))
        assert grants == ["S-1-5-1-1", "S-1-5-6-6", "S-1-5-8-8"]

    @pytest.mark.parametrize("write_mask_bit", [0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000])
    def test_every_write_bit_of_the_policy_counts(self, write_mask_bit):
        entry, = _acl.parse_acl(acl(ace(0x00, mask(write_mask_bit) + sid(1))))
        assert entry.grants_write

    def test_a_mandatory_label_is_not_a_grant_even_though_its_bits_overlap(self):
        # SYSTEM_MANDATORY_LABEL_ACE_TYPE is 0x11; NO_WRITE_UP | NO_READ_UP overlap write bits.
        entry, = _acl.parse_acl(acl(ace(0x11, mask(0x3) + sid(16, 0x3000))))
        assert entry.mask is None and not entry.grants_write and not entry.unparsed

    def test_a_compound_allowed_ace_fails_closed(self):
        # ACCESS_ALLOWED_COMPOUND_ACE_TYPE is 0x04; treated fail-closed as an unreadable grant.
        entry, = _acl.parse_acl(acl(ace(0x04, mask(0x2) + b"\x01\x00\x00\x00" + sid(1) + sid(2))))
        assert entry.unparsed and entry.grants_write and entry.sid is None
        assert _acl.write_grants([entry]) == [None]

    def test_an_entry_of_an_unknown_type_is_reported_and_never_treated_as_harmless(self):
        entries = _acl.parse_acl(acl(ace(0x50, mask(0x4) + bytes(20)), ace(0x00, mask(0x2) + sid(1))))
        assert entries[0].unparsed and _acl.unreadable(entries) == [0x50]
        assert _acl.write_grants(entries) == ["S-1-5-1"]

    def test_logon_session_identifiers(self):
        assert _acl.is_logon_session("S-1-5-5-0-123456")
        assert not _acl.is_logon_session("S-1-5-32-544")


def test_every_principal_named_in_the_policy_exists_as_a_constant():
    assert _acl.PRINCIPAL_NAMES[EVERYONE] == "Everyone"
    assert _acl.PRINCIPAL_NAMES[USERS] == "BUILTIN\\Users"
    assert _acl.PRINCIPAL_NAMES[_acl.SYSTEM] == "SYSTEM"
    assert _acl.PRINCIPAL_NAMES[_acl.ADMINISTRATORS] == "BUILTIN\\Administrators"


class TestWhoMayWrite:
    """Which write grants make an object shared, decided from the bytes as Windows writes them."""

    ME_TRUSTED = {ME, _acl.SYSTEM, _acl.ADMINISTRATORS, _acl.CREATOR_OWNER, _acl.OWNER_RIGHTS}

    @staticmethod
    def granted(*sids: bytes, rights: int = 0x1F01FF, kind: int = 0x00) -> list[Ace]:
        return _acl.parse_acl(acl(*(ace(kind, mask(rights) + trustee) for trustee in sids)))

    def test_the_private_list_python_writes_on_windows_names_no_other_account(self):
        """Observed on Windows 10 with Python 3.13: every directory made with mode 0o700, which
        ``tempfile.mkdtemp()`` does, gets a list of exactly these three grants. The third names
        whoever owns the object, not some other account."""
        aces = TestWhoMayWrite.granted(sid(18), sid(32, 544), sid(4, authority=3))
        assert [item.sid for item in aces] == ["S-1-5-18", _acl.ADMINISTRATORS, _acl.OWNER_RIGHTS]
        assert _acl.OWNER_RIGHTS == "S-1-3-4"
        assert untrusted_writers(aces, TestWhoMayWrite.ME_TRUSTED) == ([], [])

    def test_the_owner_the_placeholders_and_this_exact_logon_session_are_trusted(self):
        this_logon = "S-1-5-5-0-777"
        trusted = TestWhoMayWrite.ME_TRUSTED | {this_logon}
        for trustee in (sid(21, 1, 2, 3, 1001), sid(0, authority=3), sid(4, authority=3), sid(5, 0, 777),
                        sid(18), sid(32, 544)):
            assert untrusted_writers(TestWhoMayWrite.granted(trustee), trusted) == ([], [])

    def test_another_logon_session_is_not_trusted(self):
        this_logon = "S-1-5-5-0-777"
        trusted = TestWhoMayWrite.ME_TRUSTED | {this_logon}
        others, unreadable = untrusted_writers(TestWhoMayWrite.granted(sid(5, 0, 999)), trusted)
        assert others == ["another account or group"] and unreadable == []

    @pytest.mark.parametrize(("trustee", "shown"), [
        (sid(0, authority=1), "Everyone"),  # S-1-1-0
        (sid(32, 545), "BUILTIN\\Users"),
        (sid(11), "Authenticated Users"),  # S-1-5-11
        (sid(21, 1, 2, 3, 1002), "another account or group"),
    ])
    def test_a_write_grant_to_anyone_else_makes_the_object_shared(self, trustee, shown):
        others, unreadable = untrusted_writers(
            TestWhoMayWrite.granted(sid(18), sid(32, 544), trustee), TestWhoMayWrite.ME_TRUSTED)
        assert (others, unreadable) == ([shown], [])

    def test_only_the_bits_that_write_a_directory_count(self):
        # Reading and executing, and even taking or changing the list itself, do not write the directory.
        everyone = sid(0, authority=1)
        for rights in (0x1, 0x20, 0x80, 0x10, 0x100, 0x20000, 0x100000, 0x8):
            assert untrusted_writers(TestWhoMayWrite.granted(everyone, rights=rights),
                                     TestWhoMayWrite.ME_TRUSTED) == ([], [])
        for rights in (0x2, 0x4, 0x40, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000, 0x2000000):
            assert untrusted_writers(TestWhoMayWrite.granted(everyone, rights=rights),
                                     TestWhoMayWrite.ME_TRUSTED) == (["Everyone"], [])

    def test_an_entry_whose_type_cannot_be_read_makes_the_object_shared(self):
        aces = TestWhoMayWrite.granted(sid(18), sid(1, 0), kind=0x50)  # Not a type whose meaning is known.
        assert all(item.unparsed and not item.grants_write for item in aces)
        others, unreadable = untrusted_writers(aces, TestWhoMayWrite.ME_TRUSTED)
        assert others == [] and unreadable == [0x50]
