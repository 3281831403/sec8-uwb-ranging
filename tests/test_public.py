"""Public smoke tests for UWB ranging sessions."""

from __future__ import annotations

import hashlib

import pytest

from uwbrange import (
    assign_slots,
    build_ie,
    check_ranging_control,
    check_report,
    distance_cm,
    parse_ie,
    parse_ranging_control,
    parse_report,
    range_session,
)

BLOCK = 7


def control_value(round_duration=400, slot_duration=100, sts_mode=1, devices=4, slots=4):
    return (
        round_duration.to_bytes(2, "big")
        + slot_duration.to_bytes(2, "big")
        + bytes([sts_mode, devices, slots])
    )


def control_ie(round_duration=None, slot_duration=100, sts_mode=1, devices=4, slots=4):
    if round_duration is None:
        round_duration = slot_duration * slots
    value = control_value(round_duration, slot_duration, sts_mode, devices, slots)
    return build_ie([(0x0001, value)])


def report(address=0x0011, slot=0, t_rx=1300, t_tx=1000, quality=90, block=BLOCK):
    return (
        bytes([0xA7, 1])
        + block.to_bytes(2, "little")
        + bytes([1, slot])
        + address.to_bytes(2, "little")
        + t_rx.to_bytes(4, "little")
        + t_tx.to_bytes(4, "little")
        + bytes([quality, 0])
    )


def policy(**overrides):
    value = {
        "sts_modes": [1, 2],
        "max_devices": 8,
        "block": BLOCK,
        "quality_min": 60,
        "start_slot": 0,
        "reply_ticks": 100,
    }
    value.update(overrides)
    return value


def test_elements_are_ordered_and_terminated():
    blob = build_ie([(0x0002, b"\x09"), (0x0001, control_value())])
    assert [ident for ident, _ in parse_ie(blob)] == [1, 2]
    with pytest.raises(ValueError):
        parse_ie(blob[:-3])
    descending = b"\x00\x02\x01\x09" + b"\x00\x01\x01\x01" + b"\x00\x00\x00"
    with pytest.raises(ValueError):
        parse_ie(descending)
    with pytest.raises(ValueError):
        parse_ie(b"\x00\x01\x07" + control_value())
    with pytest.raises(ValueError):
        build_ie([(0x0001, b""), (0x0001, b"")])


def test_control_element_is_seven_bytes():
    control = parse_ranging_control(control_value())
    assert control == {
        "round_duration": 400,
        "slot_duration": 100,
        "sts_mode": 1,
        "device_count": 4,
        "slot_count": 4,
    }
    assert check_ranging_control(control, policy())["ok"] is True
    assert check_ranging_control(control, policy(sts_modes=[2]))["reason"] == "sts"
    assert check_ranging_control(
        parse_ranging_control(control_value(devices=4, slots=3)), policy()
    )["reason"] == "slots"
    assert check_ranging_control(
        parse_ranging_control(control_value(round_duration=500)), policy()
    )["reason"] == "duration"
    with pytest.raises(ValueError):
        parse_ranging_control(control_value()[:6])


def test_slots_follow_the_address_order_and_wrap():
    result = assign_slots([0x0033, 0x0011, 0x0022], {"slot_count": 4, "start_slot": 2})
    assert result["slots"] == {0x0011: 2, 0x0022: 3, 0x0033: 0}
    assert assign_slots([0x0011, 0x0012], {"slot_count": 2, "start_slot": 1})["slots"] == {
        0x0011: 1,
        0x0012: 0,
    }
    assert assign_slots([1, 2, 3], {"slot_count": 2})["reason"] == "slots"
    with pytest.raises(ValueError):
        assign_slots([1, 1], {"slot_count": 2})


def test_reports_are_checked_before_timing():
    slots = {0x0011: 0}
    report_data = parse_report(report())
    assert report_data["address"] == 0x0011
    assert report_data["t_rx"] == 1300
    assert check_report(report_data, policy(), slots)["ok"] is True
    assert check_report(report_data, policy(block=8), slots)["reason"] == "block"
    assert check_report(report_data, policy(quality_min=95), slots)["reason"] == "quality"
    assert check_report(parse_report(report(slot=1)), policy(), slots)["reason"] == "slot"
    assert check_report(parse_report(report(address=0x0099)), policy(), slots)["reason"] == "address"
    with pytest.raises(ValueError):
        parse_report(report()[:-1])


def test_distance_and_session_summary():
    assert distance_cm({"t_rx": 1300, "t_tx": 1000}, 100) == 3000
    assert distance_cm({"t_rx": 1300, "t_tx": 1000}, 0) == 4500
    with pytest.raises(ValueError):
        distance_cm({"t_rx": 1301, "t_tx": 1000}, 100)
    result = range_session(
        control_ie(devices=1, slots=1),
        [0x0011],
        [report()],
        policy(),
    )
    assert result["ok"] is True
    assert result["slots"] == {0x0011: 0}
    assert result["distances"] == {0x0011: 3000}
    assert result["mean_cm"] == 3000
    assert result["digest"] == hashlib.sha256(b"0011:0:3000").hexdigest()[:32]