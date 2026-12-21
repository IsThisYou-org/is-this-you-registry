"""RFC 1982 serial comparison."""

from registry.serial import serial_gt


def test_serial_gt_plain():
    assert serial_gt(2, 1)
    assert not serial_gt(1, 1)
    assert not serial_gt(1, 2)


def test_serial_wrap():
    assert serial_gt(0, 0xFFFFFFFF)
    assert serial_gt(1, 0xFFFFFFFF)
    assert not serial_gt(0xFFFFFFFF, 0)
    assert not serial_gt(0x80000000, 0)
