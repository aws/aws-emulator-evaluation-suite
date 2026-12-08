"""list-virtual-mfa-devices-unassigned-marker-walk."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-virtual-mfa-devices-unassigned-marker-walk"
GROUP = "pagination"
SERVICES = ["iam"]

_MFA_SERIAL = re.compile(r"^arn:aws[\w-]*:iam::\d{12}:mfa/.+$")


def _gone_ok(undo):
    """A cleanup that treats only NoSuchEntity as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return run_undo


def _unassigned_serials(iam) -> set[str]:
    out = set()
    for page in iam.get_paginator("list_virtual_mfa_devices").paginate(AssignmentStatus="Unassigned"):
        out.update(d["SerialNumber"] for d in page["VirtualMFADevices"])
    return out


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return 60.0 if left is None else max(10.0, min(90.0, left - 30.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListVirtualMFADevices for Unassigned devices at MaxItems=1 pages through Marker to a last
    page without one, and the walk returns each of two new unassigned devices exactly once.
    """
    iam = ctx.client("iam")
    mine = set()
    for label in ("left", "right"):
        name = ctx.unique_name(f"sim2real-vmfa{label}-")
        device = iam.create_virtual_mfa_device(
            VirtualMFADeviceName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["VirtualMFADevice"]
        serial = device["SerialNumber"]
        ctx.on_cleanup(_gone_ok(lambda s=serial: iam.delete_virtual_mfa_device(SerialNumber=s)))
        assert _MFA_SERIAL.match(serial), f"CreateVirtualMFADevice returned a serial of unexpected shape: {serial!r}"
        assert serial.endswith(f":mfa/{name}"), f"the serial does not end in the device name {name!r}: {serial!r}"
        mine.add(serial)

    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        if mine <= _unassigned_serials(iam):
            break
        if time.monotonic() > deadline:
            raise AssertionError("an unpaged Unassigned listing never showed both new devices")
        time.sleep(1)

    first = iam.list_virtual_mfa_devices(AssignmentStatus="Unassigned", MaxItems=1)
    assert len(first["VirtualMFADevices"]) == 1, f"a truncated MaxItems=1 page returned {len(first['VirtualMFADevices'])} devices"
    assert first["IsTruncated"] is True, f"first page with at least two unassigned devices was not truncated: {first['IsTruncated']!r}"
    assert first.get("Marker"), "a truncated first page carried no Marker"

    listed = [d["SerialNumber"] for d in first["VirtualMFADevices"]]
    marker = first["Marker"]
    issued = {marker}
    pages = 1
    walk_deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        page = iam.list_virtual_mfa_devices(AssignmentStatus="Unassigned", MaxItems=1, Marker=marker)
        pages += 1
        held = len(page["VirtualMFADevices"])
        if page["IsTruncated"]:
            assert held == 1, f"truncated page {pages} held {held} devices at MaxItems=1"
        else:
            assert held <= 1, f"last page {pages} held {held} devices at MaxItems=1"
        listed.extend(d["SerialNumber"] for d in page["VirtualMFADevices"])
        if not page["IsTruncated"]:
            assert "Marker" not in page, "the last page still carried a Marker"
            break
        assert page.get("Marker"), f"truncated page {pages} carried no Marker"
        marker = page["Marker"]
        assert marker not in issued, f"page {pages} handed back a Marker an earlier page already returned"
        issued.add(marker)
        if time.monotonic() > walk_deadline:
            raise AssertionError(f"the Unassigned walk was still truncated after {pages} pages when its wait budget ran out")

    own_counts = sorted(listed.count(s) for s in mine)
    assert own_counts == [1, 1], f"the walk returned the two new devices {own_counts!r} times, expected once each"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
