"""Parse a GPO's Group Policy refresh settings out of its ``Registry.pol``.

A GPO stores administrative-template registry policy in a binary ``Registry.pol``
file in SYSVOL (``<GUID>\\Machine\\Registry.pol``), in the MS-GPREG PReg format.
The Group Policy refresh cadence is five values under
``Software\\Policies\\Microsoft\\Windows\\System``:

* ``GroupPolicyRefreshTime`` / ``GroupPolicyRefreshTimeOffset`` — the background
  refresh interval and its random extra, in minutes, for a MEMBER computer.
* ``GroupPolicyRefreshTimeDC`` / ``GroupPolicyRefreshTimeOffsetDC`` — the same
  for a DOMAIN CONTROLLER.
* ``DisableBkGroupPolicy`` — when ``1``, background refresh never runs; policy
  is applied only at restart (and manual ``gpupdate``).

Any authenticated user can read SYSVOL, so this needs no administrator rights.
The value is DOMAIN policy; a per-computer LOCAL override is NOT readable
without administrator access on that computer, so a window derived from this is
the domain-policy answer and the derivation marks it as such.

Pure stdlib (bytes in, dataclass out). No SYSVOL, no network: the SYSVOL walk
reads the file and hands the bytes here.

Format reference: MS-GPREG 2.2.1. A file is ``PReg`` + a 4-byte version, then a
sequence of ``[key;value;type;size;data]`` records where the brackets and
semicolons are literal UTF-16LE characters, key and value are NUL-terminated
UTF-16LE strings, type and size are 32-bit little-endian, and data is ``size``
bytes. A REG_DWORD value's data is 4 little-endian bytes.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

#: The registry key the five refresh values live under (MS-GPOL).
REFRESH_REGISTRY_KEY = r"Software\Policies\Microsoft\Windows\System"

#: REG_DWORD, the only type the refresh values legitimately use.
_REG_DWORD = 4

_PREG_SIGNATURE = b"PReg"
#: UTF-16LE encodings of the record delimiters.
_OPEN = "[".encode("utf-16-le")
_CLOSE = "]".encode("utf-16-le")
_SEMI = ";".encode("utf-16-le")
_U16_NUL = b"\x00\x00"


@dataclass(frozen=True)
class GpoRefreshSettings:
    """The refresh cadence one GPO's ``Registry.pol`` configures.

    Every field is ``None`` when that GPO does not set it, so a caller can tell
    "this GPO configures nothing" from "this GPO sets the interval to 0". The
    minutes are exactly the DWORD the directory stores; the derivation applies
    the OS defaults when a field is ``None`` across every applicable GPO.
    """

    refresh_time_minutes: int | None = None
    refresh_offset_minutes: int | None = None
    refresh_time_dc_minutes: int | None = None
    refresh_offset_dc_minutes: int | None = None
    #: ``True`` when background refresh is disabled, ``False`` when explicitly
    #: enabled, ``None`` when the GPO does not set it.
    background_disabled: bool | None = None

    @property
    def is_empty(self) -> bool:
        """Whether this GPO configures none of the refresh values."""
        return (
            self.refresh_time_minutes is None
            and self.refresh_offset_minutes is None
            and self.refresh_time_dc_minutes is None
            and self.refresh_offset_dc_minutes is None
            and self.background_disabled is None
        )

    def to_dict(self) -> dict[str, int | bool]:
        """A JSON-safe mapping of only the fields this GPO actually sets."""
        out: dict[str, int | bool] = {}
        if self.refresh_time_minutes is not None:
            out["refresh_time_minutes"] = self.refresh_time_minutes
        if self.refresh_offset_minutes is not None:
            out["refresh_offset_minutes"] = self.refresh_offset_minutes
        if self.refresh_time_dc_minutes is not None:
            out["refresh_time_dc_minutes"] = self.refresh_time_dc_minutes
        if self.refresh_offset_dc_minutes is not None:
            out["refresh_offset_dc_minutes"] = self.refresh_offset_dc_minutes
        if self.background_disabled is not None:
            out["background_disabled"] = self.background_disabled
        return out

    @classmethod
    def from_dict(cls, raw: object) -> "GpoRefreshSettings":
        """Rebuild from :meth:`to_dict` output (a stored node property)."""
        if not isinstance(raw, dict):
            return cls()

        def _int(key: str) -> int | None:
            value = raw.get(key)
            return int(value) if isinstance(value, int) and not isinstance(value, bool) else None

        bg = raw.get("background_disabled")
        return cls(
            refresh_time_minutes=_int("refresh_time_minutes"),
            refresh_offset_minutes=_int("refresh_offset_minutes"),
            refresh_time_dc_minutes=_int("refresh_time_dc_minutes"),
            refresh_offset_dc_minutes=_int("refresh_offset_dc_minutes"),
            background_disabled=bg if isinstance(bg, bool) else None,
        )


#: value-name (case-folded) -> the field it fills.
_VALUE_FIELDS: dict[str, str] = {
    "grouppolicyrefreshtime": "refresh_time_minutes",
    "grouppolicyrefreshtimeoffset": "refresh_offset_minutes",
    "grouppolicyrefreshtimedc": "refresh_time_dc_minutes",
    "grouppolicyrefreshtimeoffsetdc": "refresh_offset_dc_minutes",
    "disablebkgrouppolicy": "background_disabled",
}


def _read_u16_string(data: bytes, index: int) -> tuple[str, int]:
    """Read a NUL-terminated UTF-16LE string from ``index``; return (text, next)."""
    end = index
    n = len(data)
    while end + 1 < n:
        if data[end] == 0 and data[end + 1] == 0:
            break
        end += 2
    text = data[index:end].decode("utf-16-le", errors="ignore")
    return text, end + 2  # skip the NUL terminator


def _expect(data: bytes, index: int, token: bytes) -> int | None:
    """Return the index past ``token`` at ``index``, or ``None`` on mismatch."""
    if data[index : index + len(token)] == token:
        return index + len(token)
    return None


def parse_registry_pol_refresh_settings(data: bytes) -> GpoRefreshSettings:
    """Extract the five Group Policy refresh values from ``Registry.pol`` bytes.

    Tolerant by design: a malformed record is skipped (scan to the next ``[``)
    rather than aborting the file, and a non-DWORD-typed refresh value is
    ignored rather than coerced. Returns empty settings for a non-PReg blob.
    """
    if not data or data[: len(_PREG_SIGNATURE)] != _PREG_SIGNATURE:
        return GpoRefreshSettings()

    fields: dict[str, int | bool] = {}
    want_key = REFRESH_REGISTRY_KEY.casefold()
    i = len(_PREG_SIGNATURE) + 4  # signature + version
    n = len(data)
    while i < n:
        after_open = _expect(data, i, _OPEN)
        if after_open is None:
            i += 2  # not a record boundary; step one UTF-16 unit and re-scan
            continue
        key, j = _read_u16_string(data, after_open)
        j2 = _expect(data, j, _SEMI)
        if j2 is None:
            i = after_open
            continue
        value, j = _read_u16_string(data, j2)
        j2 = _expect(data, j, _SEMI)
        if j2 is None:
            i = after_open
            continue
        if j2 + 4 > n:
            break
        rtype = struct.unpack_from("<I", data, j2)[0]
        j = _expect(data, j2 + 4, _SEMI)
        if j is None:
            i = after_open
            continue
        if j + 4 > n:
            break
        size = struct.unpack_from("<I", data, j)[0]
        j += 4
        j2 = _expect(data, j, _SEMI)
        if j2 is None:
            i = after_open
            continue
        payload = data[j2 : j2 + size]
        after = _expect(data, j2 + size, _CLOSE)
        # Advance past this record for the next iteration regardless of match.
        i = after if after is not None else (j2 + size)

        field = _VALUE_FIELDS.get(value.strip().casefold())
        if field is None or key.strip().casefold() != want_key:
            continue
        if rtype != _REG_DWORD or len(payload) < 4:
            continue  # a refresh value that is not a DWORD is malformed; ignore
        number = struct.unpack_from("<I", payload, 0)[0]
        if field == "background_disabled":
            fields[field] = bool(number)
        else:
            fields[field] = number

    return GpoRefreshSettings(
        refresh_time_minutes=fields.get("refresh_time_minutes"),  # type: ignore[arg-type]
        refresh_offset_minutes=fields.get("refresh_offset_minutes"),  # type: ignore[arg-type]
        refresh_time_dc_minutes=fields.get("refresh_time_dc_minutes"),  # type: ignore[arg-type]
        refresh_offset_dc_minutes=fields.get("refresh_offset_dc_minutes"),  # type: ignore[arg-type]
        background_disabled=fields.get("background_disabled"),  # type: ignore[arg-type]
    )


__all__ = (
    "REFRESH_REGISTRY_KEY",
    "GpoRefreshSettings",
    "parse_registry_pol_refresh_settings",
)
