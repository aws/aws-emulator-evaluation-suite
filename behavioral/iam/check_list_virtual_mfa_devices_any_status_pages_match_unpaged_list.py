"""list-virtual-mfa-devices-any-status-pages-match-unpaged-list."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-virtual-mfa-devices-any-status-pages-match-unpaged-list"
GROUP = "pagination"
SERVICES = ["iam"]

_TAG = [{"Key": "sim2real", "Value": "vmfa-any-walk"}]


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


def _totp(seed_b32: bytes, step: int) -> str:
    """The six-digit RFC 6238 code for 30-second ``step`` of a base32 seed."""
    key = base64.b32decode(seed_b32)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _enable(iam, user: str, serial: str, seed: bytes) -> None:
    """Enable the device with two consecutive codes, retrying once the time step rolls over."""
    for attempt in range(3):
        step = int(time.time()) // 30
        try:
            iam.enable_mfa_device(
                UserName=user, SerialNumber=serial,
                AuthenticationCode1=_totp(seed, step - 1), AuthenticationCode2=_totp(seed, step),
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAuthenticationCode" or attempt == 2:
                raise
        while int(time.time()) // 30 == step:
            time.sleep(1)


def _paged(iam, time_left, page_size: int, **kw) -> tuple[list[dict], int]:
    """Every device across MaxItems-sized pages, following Marker; and the page count."""
    out: list[dict] = []
    marker = None
    seen_markers: set[str] = set()
    pages = 0
    while True:
        args = dict(kw, MaxItems=page_size)
        if marker:
            args["Marker"] = marker
        page = iam.list_virtual_mfa_devices(**args)
        pages += 1
        held = page["VirtualMFADevices"]
        assert len(held) <= page_size, f"page {pages} held {len(held)} devices at MaxItems={page_size}"
        out.extend(held)
        if not page["IsTruncated"]:
            assert "Marker" not in page, f"untruncated page {pages} still carried a Marker"
            return out, pages
        marker = page.get("Marker")
        assert marker, f"truncated page {pages} carried no Marker"
        assert marker not in seen_markers, f"page {pages} repeated an earlier Marker"
        seen_markers.add(marker)
        left = time_left()
        assert left is None or left > 30, f"the paged walk was still truncated after {pages} pages"


def _default_listing(iam) -> list[dict]:
    """Every device from a call with no MaxItems, following Marker only while a page reports truncation."""
    out: list[dict] = []
    args: dict = {}
    while True:
        page = iam.list_virtual_mfa_devices(**args)
        out.extend(page["VirtualMFADevices"])
        assert isinstance(page["IsTruncated"], bool), f"IsTruncated was {page['IsTruncated']!r}"
        if not page["IsTruncated"]:
            assert "Marker" not in page, "an untruncated default listing still carried a Marker"
            return out
        assert page.get("Marker"), "a truncated default listing carried no Marker"
        assert page["Marker"] != args.get("Marker"), "a default listing page repeated its Marker"
        args = {"Marker": page["Marker"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListVirtualMFADevices with no status filter at MaxItems=1 returns the same own devices
    as a listing with no MaxItems, each once, with the assigned one carrying its user in both.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-vmfaw-u-")
    iam.create_user(UserName=user, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    devices: dict[str, bytes] = {}
    for label in ("a", "b", "c"):
        name = ctx.unique_name(f"sim2real-vmfaw-{label}-")
        dev = iam.create_virtual_mfa_device(VirtualMFADeviceName=name, Tags=_TAG)["VirtualMFADevice"]
        serial = dev["SerialNumber"]
        ctx.on_cleanup(_teardown(lambda s=serial: iam.delete_virtual_mfa_device(SerialNumber=s), "NoSuchEntity"))
        assert serial.endswith(f":mfa/{name}"), f"serial {serial!r} does not end in the device name"
        devices[serial] = dev["Base32StringSeed"]

    assigned = sorted(devices)[0]
    _enable(iam, user, assigned, devices[assigned])
    ctx.on_cleanup(_teardown(
        lambda: iam.deactivate_mfa_device(UserName=user, SerialNumber=assigned), "NoSuchEntity"))
    mine = set(devices)

    # The listing is account-wide and other callers may add devices: poll until every own device
    # shows, with the assigned one carrying its user, then compare only own devices.
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(10.0, min(90.0, left - 60.0)))
    while True:
        unpaged = _default_listing(iam)
        own_unpaged = [d for d in unpaged if d["SerialNumber"] in mine]
        if {d["SerialNumber"] for d in own_unpaged} == mine and any(
            d["SerialNumber"] == assigned and "User" in d for d in own_unpaged
        ):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the unpaged listing never showed all three own devices with the assigned user: {own_unpaged!r}")
        time.sleep(2)

    paged, pages = _paged(iam, ctx.time_left, 1)
    own_paged = [d for d in paged if d["SerialNumber"] in mine]
    assert pages >= 3, f"a MaxItems=1 walk over at least three devices took only {pages} page(s)"

    paged_serials = sorted(d["SerialNumber"] for d in own_paged)
    unpaged_serials = sorted(d["SerialNumber"] for d in own_unpaged)
    assert paged_serials == sorted(mine), f"the paged walk returned own devices {len(paged_serials)} times for 3 devices"
    assert paged_serials == unpaged_serials, "the paged and unpaged listings disagree on the own devices"

    for view, rows in (("paged", own_paged), ("unpaged", own_unpaged)):
        for d in rows:
            if d["SerialNumber"] == assigned:
                assert d.get("User", {}).get("UserName") == user, f"{view} assigned device user was {d.get('User')!r}"
                assert "EnableDate" in d, f"{view} assigned device carried no EnableDate: {sorted(d)!r}"
            else:
                assert "User" not in d, f"{view} unassigned device carried a user: {d.get('User')!r}"
                assert "EnableDate" not in d, f"{view} unassigned device carried an EnableDate"

    only_assigned, _ = _paged(iam, ctx.time_left, 1, AssignmentStatus="Assigned")
    own_assigned = sorted(d["SerialNumber"] for d in only_assigned if d["SerialNumber"] in mine)
    assert own_assigned == [assigned], f"the Assigned walk returned {len(own_assigned)} own devices, expected only the enabled one"

    only_unassigned, _ = _paged(iam, ctx.time_left, 1, AssignmentStatus="Unassigned")
    own_unassigned = sorted(d["SerialNumber"] for d in only_unassigned if d["SerialNumber"] in mine)
    assert own_unassigned == sorted(mine - {assigned}), (
        f"the Unassigned walk returned {len(own_unassigned)} own devices, expected the two never enabled"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
