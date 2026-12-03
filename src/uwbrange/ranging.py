"""Ranging control and measurement handling for an 802.15.4z network.

A session starts from a control information element that fixes the round and
slot durations, the secure ranging mode and the number of slots.  Devices are
then given one slot each, in ascending short address order, and each report is
checked before its two way timing is turned into a distance in centimetres.
Every stage runs in a fixed order and a refusal never publishes a distance.
"""

from __future__ import annotations

import hashlib

IE_TERMINATOR = 0x0000
IE_CONTROL = 0x0001
MAGIC = 0xA7
VERSION = 1
REPORT_LENGTH = 18
TICK_CM = 30
SLOT_LIMIT = 255


def _bad(reason):
    return {"ok": False, "reason": reason}


def _no(reason):
    return {"ok": False, "reason": reason, "slots": None, "distances": None,
            "mean_cm": None, "digest": None}


def build_ie(items):
    """Serialise information elements in ascending identifier order."""
    if not isinstance(items, (list, tuple)) or not items:
        raise ValueError("elements must be a non-empty sequence")
    seen = set()
    ordered = []
    for entry in items:
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise ValueError("an element is a pair of identifier and value")
        ident, value = entry
        if isinstance(ident, bool) or not isinstance(ident, int):
            raise ValueError("identifier must be an integer")
        if not 0 < ident <= 0xFFFF:
            raise ValueError("identifier is out of range")
        if ident in seen:
            raise ValueError("identifier is repeated")
        seen.add(ident)
        if not isinstance(value, (bytes, bytearray)):
            raise ValueError("value must be bytes")
        if len(value) > 0xFF:
            raise ValueError("value is too long")
        ordered.append((ident, bytes(value)))
    ordered.sort(key=lambda entry: entry[0])
    body = b"".join(
        ident.to_bytes(2, "big") + bytes([len(value)]) + value
        for ident, value in ordered
    )
    return body + b"\x00\x00\x00"


def parse_ie(blob):
    """Read the element list, requiring ascending identifiers and a terminator."""
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        raise ValueError("element list must be bytes")
    blob = bytes(blob)
    items = []
    offset = 0
    closed = False
    while offset < len(blob):
        if offset + 3 > len(blob):
            raise ValueError("element header is truncated")
        ident = int.from_bytes(blob[offset:offset + 2], "big")
        size = blob[offset + 2]
        offset += 3
        if offset + size > len(blob):
            raise ValueError("element body is truncated")
        value = blob[offset:offset + size]
        offset += size
        if ident == IE_TERMINATOR:
            if size:
                raise ValueError("terminator carries a value")
            if offset != len(blob):
                raise ValueError("terminator must be the last element")
            closed = True
            break
        if items and ident <= items[-1][0]:
            raise ValueError("identifiers must strictly increase")
        items.append((ident, value))
    if not closed:
        raise ValueError("element list has no terminator")
    return items


def parse_ranging_control(value):
    """Read the ranging control element body."""
    if not isinstance(value, (bytes, bytearray)) or len(value) != 7:
        raise ValueError("ranging control must be seven bytes")
    value = bytes(value)
    return {
        "round_duration": int.from_bytes(value[0:2], "big"),
        "slot_duration": int.from_bytes(value[2:4], "big"),
        "sts_mode": value[4],
        "device_count": value[5],
        "slot_count": value[6],
    }


def check_ranging_control(control, policy):
    """Validate the control element against the local policy."""
    if not isinstance(control, dict):
        raise ValueError("control must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    modes = policy.get("sts_modes", (1, 2))
    if not isinstance(modes, (list, tuple)) or not modes:
        raise ValueError("policy needs sts modes")
    limit = policy.get("max_devices", 8)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max devices must be a positive integer")
    if control["sts_mode"] not in modes:
        return _bad("sts")
    if control["device_count"] > limit:
        return _bad("devices")
    if control["slot_count"] < control["device_count"]:
        return _bad("slots")
    if control["round_duration"] != control["slot_duration"] * control["slot_count"]:
        return _bad("duration")
    if control["slot_duration"] < 1:
        return _bad("duration")
    return {"ok": True, "reason": None}


def assign_slots(devices, policy):
    """Give each device one slot, in ascending address order."""
    if not isinstance(devices, (list, tuple)) or not devices:
        raise ValueError("devices must be a non-empty sequence")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    slot_count = policy.get("slot_count")
    if isinstance(slot_count, bool) or not isinstance(slot_count, int) or slot_count < 1:
        raise ValueError("policy needs a positive slot count")
    start = policy.get("start_slot", 0)
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise ValueError("start slot must be a non-negative integer")
    seen = set()
    for address in devices:
        if isinstance(address, bool) or not isinstance(address, int) or not 0 <= address <= 0xFFFF:
            raise ValueError("device address is out of range")
        if address in seen:
            raise ValueError("device address is repeated")
        seen.add(address)
    if len(devices) > slot_count:
        return _bad("slots")
    ordered = sorted(devices)
    return {
        "ok": True,
        "reason": None,
        "slots": {
            address: (start + index) % slot_count for index, address in enumerate(ordered)
        },
    }


def parse_report(blob):
    """Read one measurement report."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError("report must be bytes")
    blob = bytes(blob)
    if len(blob) != REPORT_LENGTH:
        raise ValueError("report has the wrong length")
    if blob[0] != MAGIC:
        raise ValueError("report magic is wrong")
    if blob[1] != VERSION:
        raise ValueError("report version is not supported")
    if blob[17] != 0:
        raise ValueError("report reserved byte must be zero")
    return {
        "version": blob[1],
        "block": int.from_bytes(blob[2:4], "little"),
        "round": blob[4],
        "slot": blob[5],
        "address": int.from_bytes(blob[6:8], "little"),
        "t_rx": int.from_bytes(blob[8:12], "little"),
        "t_tx": int.from_bytes(blob[12:16], "little"),
        "quality": blob[16],
    }


def check_report(report, policy, slots):
    """Check one report against the session that allocated the slots."""
    if not isinstance(report, dict):
        raise ValueError("report must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    if not isinstance(slots, dict):
        raise ValueError("slot table must be a mapping")
    if report["block"] != policy.get("block"):
        return _bad("block")
    if report["address"] not in slots:
        return _bad("address")
    if report["slot"] != slots[report["address"]]:
        return _bad("slot")
    quality = policy.get("quality_min", 0)
    if isinstance(quality, bool) or not isinstance(quality, int):
        raise ValueError("quality floor must be an integer")
    if report["quality"] < quality:
        return _bad("quality")
    if report["t_rx"] <= report["t_tx"]:
        return _bad("timing")
    return {"ok": True, "reason": None}


def distance_cm(report, reply_ticks):
    """Turn the two way timing into a one way distance."""
    if not isinstance(report, dict):
        raise ValueError("report must be a mapping")
    if isinstance(reply_ticks, bool) or not isinstance(reply_ticks, int) or reply_ticks < 0:
        raise ValueError("reply ticks must be a non-negative integer")
    span = report["t_rx"] - report["t_tx"] - reply_ticks
    if span <= 0 or span % 2:
        raise ValueError("round trip is not a usable even span")
    return (span // 2) * TICK_CM


def _session_digest(slots, distances):
    """Fold the allocation and the distances into a stable identifier."""
    if not isinstance(slots, dict) or not isinstance(distances, dict):
        raise ValueError("session tables must be mappings")
    lines = ["%04X:%d:%d" % (address, slots[address], distances[address])
             for address in sorted(distances)]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()[:32]


def range_session(control_ie, devices, reports, policy):
    """Run the ranging pipeline and report the first failing stage."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    reply = policy.get("reply_ticks", 0)
    if isinstance(reply, bool) or not isinstance(reply, int) or reply < 0:
        raise ValueError("policy needs a non-negative reply delay")
    try:
        elements = parse_ie(control_ie)
    except ValueError:
        return _no("ie")
    bodies = [value for ident, value in elements if ident == IE_CONTROL]
    if len(bodies) != 1:
        return _no("control")
    try:
        control = parse_ranging_control(bodies[0])
    except ValueError:
        return _no("control")
    verdict = check_ranging_control(control, policy)
    if not verdict["ok"]:
        return _no(verdict["reason"])
    allocated = assign_slots(devices, {**policy, "slot_count": control["slot_count"]})
    if not allocated["ok"]:
        return _no(allocated["reason"])
    slots = allocated["slots"]
    distances = {}
    for blob in reports:
        try:
            report = parse_report(blob)
        except ValueError:
            return _no("report")
        verdict = check_report(report, policy, slots)
        if not verdict["ok"]:
            return _no(verdict["reason"])
        try:
            distances[report["address"]] = distance_cm(report, reply)
        except ValueError:
            return _no("distance")
    if set(distances) != set(slots):
        return _no("report")
    mean = sum(distances.values()) // len(distances)
    return {
        "ok": True,
        "reason": None,
        "slots": dict(slots),
        "distances": dict(distances),
        "mean_cm": mean,
        "digest": _session_digest(slots, distances),
    }