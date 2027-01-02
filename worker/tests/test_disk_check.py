"""Disk encryption checks, with made-up lsblk and BitLocker output."""
import worker


def row(name, kname, pkname, kind, fstype="", mount=""):
    return f'NAME="{name}" KNAME="{kname}" PKNAME="{pkname}" TYPE="{kind}" FSTYPE="{fstype}" MOUNTPOINT="{mount}"'


def test_luks_with_lvm_and_plain_boot():
    disks = worker.parse_linux_disks([
        row("sda", "sda", "", "disk"),
        row("sda1", "sda1", "sda", "part", "ext4", "/boot"),
        row("sda2", "sda2", "sda", "part", "crypto_LUKS"),
        row("cryptroot", "dm-0", "sda2", "crypt", "LVM2_member"),
        row("vg-root", "dm-1", "dm-0", "lvm", "ext4", "/"),
        row("vg-swap", "dm-2", "dm-0", "lvm", "swap", "[SWAP]"),
        row("loop0", "loop0", "", "loop", "squashfs", "/snap/x/1"),
    ], ["cryptroot|CRYPT-LUKS2-0123-cryptroot"])
    assert [(d["mount"], d["encrypted"], d["method"]) for d in disks] == [
        ("/", True, "LUKS2"), ("/boot", False, ""), ("swap", True, "LUKS2")]
    item = worker._disk_items(disks)[0]
    assert item["status"] == "ok" and "rule_id" not in item


def test_unencrypted_data_disk_is_a_risk():
    disks = worker.parse_linux_disks([
        row("sda", "sda", "", "disk"),
        row("sda1", "sda1", "sda", "part", "ext4", "/"),
        row("sdb", "sdb", "", "disk", "xfs", "/data"),
        row("zram0", "zram0", "", "disk", "swap", "[SWAP]"),
    ], [])
    item = worker._disk_items(disks)[0]
    assert item["rule_id"] == "DISK-NOT-ENCRYPTED" and "2 of 2" in item["summary"] and "/data" in item["summary"]


def test_volume_spanning_one_plain_disk_is_not_encrypted():
    disks = worker.parse_linux_disks([
        row("c1", "dm-0", "sda1", "crypt"),
        row("sda1", "sda1", "", "part"),
        row("sdb1", "sdb1", "", "part"),
        row("vg-data", "dm-1", "dm-0", "lvm", "ext4", "/data"),
        row("vg-data", "dm-1", "sdb1", "lvm", "ext4", "/data"),
    ], [])
    assert disks == [{"mount": "/data", "encrypted": False, "method": ""}]


def test_nothing_readable_is_unknown():
    assert worker._disk_items([])[0]["status"] == "unknown"


def test_bitlocker_states():
    assert worker._bitlocker_items(["C:|1", "D:|6"])[0]["status"] == "ok"
    off = worker._bitlocker_items(["C:|1", "D:|2", "E:|5"])[0]
    assert off["rule_id"] == "DISK-NOT-ENCRYPTED" and "D:, E:" in off["summary"]
    assert worker._bitlocker_items(["C:|"])[0]["status"] == "unknown"
    assert worker._bitlocker_items([])[0]["status"] == "unknown"
