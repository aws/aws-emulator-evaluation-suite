"""list-virtual-mfa-devices-unissued-marker-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-virtual-mfa-devices-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["iam"]

_TAG = [{"Key": "sim2real", "Value": "vmfa-marker"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListVirtualMFADevices refuses a Marker it never issued, while the Marker a truncated page
    returned continues the same listing.
    """
    iam = ctx.client("iam")
    mine = set()
    for label in ("p", "q"):
        name = ctx.unique_name(f"sim2real-vmfam-{label}-")
        serial = iam.create_virtual_mfa_device(VirtualMFADeviceName=name, Tags=_TAG)["VirtualMFADevice"]["SerialNumber"]
        ctx.on_cleanup(_teardown(lambda s=serial: iam.delete_virtual_mfa_device(SerialNumber=s), "NoSuchEntity"))
        mine.add(serial)

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        listed = {d["SerialNumber"] for p in iam.get_paginator("list_virtual_mfa_devices").paginate(
            AssignmentStatus="Unassigned") for d in p["VirtualMFADevices"]}
        if mine <= listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the Unassigned listing never showed both new devices")
        time.sleep(2)

    first = iam.list_virtual_mfa_devices(AssignmentStatus="Unassigned", MaxItems=1)
    assert first["IsTruncated"] is True and first.get("Marker"), (
        f"a MaxItems=1 page over at least two devices was not truncated with a Marker: {first['IsTruncated']!r}"
    )
    issued = first["Marker"]
    second = iam.list_virtual_mfa_devices(AssignmentStatus="Unassigned", MaxItems=1, Marker=issued)
    assert len(second["VirtualMFADevices"]) == 1, (
        f"the issued Marker continued to a page of {len(second['VirtualMFADevices'])} devices"
    )
    assert second["VirtualMFADevices"][0]["SerialNumber"] != first["VirtualMFADevices"][0]["SerialNumber"], (
        "the issued Marker returned the first page's device again"
    )

    forged = "sim2real-marker-never-issued"
    refused = _error(lambda: iam.list_virtual_mfa_devices(AssignmentStatus="Unassigned", MaxItems=1, Marker=forged))
    assert refused == ("ValidationError", "Invalid Marker."), f"an unissued Marker was answered with {refused!r}"

    again = iam.list_virtual_mfa_devices(AssignmentStatus="Unassigned", MaxItems=1, Marker=issued)
    assert len(again["VirtualMFADevices"]) == 1, (
        f"after the refused Marker the issued one continued to {len(again['VirtualMFADevices'])} devices"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
