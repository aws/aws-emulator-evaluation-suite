"""list-mfa-devices-marker-pages-each-device-once."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-mfa-devices-marker-pages-each-device-once"
GROUP = "pagination"
SERVICES = ["iam"]

_STEP_S = 30


def _one_time_code(seed: str, step: int) -> str:
    """RFC 6238 six-digit code (HMAC-SHA1) of a base32 seed at one 30-second step."""
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return str(value % 1_000_000).zfill(6)


def _teardown(undo, *gone: str):
    """Cleanup that runs ``undo`` and raises on any error but the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _enable(iam, user: str, serial: str, seed) -> None:
    """Enable the device with two consecutive codes; a refused code is retried on the next step."""
    if isinstance(seed, bytes):
        seed = seed.decode("ascii")
    for attempt in range(3):
        step = int(time.time() // _STEP_S)
        try:
            iam.enable_mfa_device(
                UserName=user,
                SerialNumber=serial,
                AuthenticationCode1=_one_time_code(seed, step),
                AuthenticationCode2=_one_time_code(seed, step + 1),
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAuthenticationCode" or attempt == 2:
                raise
        # A code pair is only valid around its own step; wait for the step to roll over.
        while int(time.time() // _STEP_S) == step:
            time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListMFADevices with MaxItems=1 over a user's two enabled devices returns one device, IsTruncated
    and a Marker; that Marker passed back returns the other device with no Marker, so every enabled
    device appears exactly once across the pages.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListMFADevices.html
    """
    iam = ctx.client("iam")
    marker_tag = [{"Key": "sim2real", "Value": CHECK}]
    user = ctx.unique_name("sim2real-behav-mfapg-")
    iam.create_user(UserName=user, Tags=marker_tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    enabled = []
    for label in ("one", "two"):
        created = iam.create_virtual_mfa_device(
            VirtualMFADeviceName=ctx.unique_name(f"sim2real-behav-mfapg-{label}-"), Tags=marker_tag
        )["VirtualMFADevice"]
        serial = created["SerialNumber"]
        ctx.on_cleanup(_teardown(
            lambda s=serial: iam.delete_virtual_mfa_device(SerialNumber=s), "NoSuchEntity"
        ))
        assert serial.startswith(f"arn:aws:iam::{ctx.account}:mfa/sim2real-behav-mfapg-{label}-"), (
            f"virtual MFA serial number does not have the account's mfa/<name> ARN shape ({len(serial)} chars)"
        )
        _enable(iam, user, serial, created["Base32StringSeed"])
        ctx.on_cleanup(_teardown(
            lambda s=serial: iam.deactivate_mfa_device(UserName=user, SerialNumber=s),
            "NoSuchEntity",
        ))
        enabled.append(serial)

    # The user's full listing converges on both enabled devices before it is paged.
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        listed = [d["SerialNumber"] for d in iam.list_mfa_devices(UserName=user)["MFADevices"]]
        if sorted(listed) == sorted(enabled):
            break
        assert time.monotonic() < deadline, (
            f"ListMFADevices never listed the two enabled devices; last answer had {len(listed)} "
            f"device(s), {sum(s in enabled for s in listed)} of them enabled by this check"
        )
        time.sleep(2)

    first = iam.list_mfa_devices(UserName=user, MaxItems=1)
    first_page = first["MFADevices"]
    assert len(first_page) == 1, f"MaxItems=1 returned {len(first_page)} devices"
    assert first.get("IsTruncated") is True, (
        f"first page of two devices was not truncated: IsTruncated={first.get('IsTruncated')!r}"
    )
    marker = first.get("Marker")
    assert isinstance(marker, str) and marker, f"truncated first page carried no Marker: {type(marker).__name__}"

    second = iam.list_mfa_devices(UserName=user, MaxItems=1, Marker=marker)
    second_page = second["MFADevices"]
    assert len(second_page) == 1, f"second page returned {len(second_page)} devices"
    assert second.get("IsTruncated") is False, (
        f"last page still truncated: IsTruncated={second.get('IsTruncated')!r}"
    )
    assert "Marker" not in second, "last page carried a Marker"

    paged = [d["SerialNumber"] for d in first_page + second_page]
    assert len(set(paged)) == 2, "the same device appeared on both pages"
    assert sorted(paged) == sorted(enabled), (
        f"pages listed {sum(s in enabled for s in paged)} of the 2 enabled devices"
    )
    foreign = [d for d in first_page + second_page if d["UserName"] != user]
    assert not foreign, f"{len(foreign)} paged device(s) name a user other than the listed one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
