"""list-mfa-devices-unissued-marker-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-mfa-devices-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["iam"]

_STEP_S = 30


def _totp(seed: str, step: int) -> str:
    """Six-digit RFC 6238 code for a base32 seed at the given 30-second step."""
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    start = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[start:start + 4])[0] & 0x7FFFFFFF
    return str(value % 1_000_000).zfill(6)


def _guarded(undo, *gone: str):
    """A cleanup that raises unless ``undo`` succeeds or fails with one of ``gone``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _add_device(ctx, iam, user: str, label: str, tag) -> str:
    """Create a virtual MFA device, enable it on ``user`` and register both undos."""
    created = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=ctx.unique_name(f"sim2real-behav-mfamk-{label}-"), Tags=tag
    )["VirtualMFADevice"]
    serial = created["SerialNumber"]
    ctx.on_cleanup(_guarded(
        lambda s=serial: iam.delete_virtual_mfa_device(SerialNumber=s), "NoSuchEntity"
    ))
    assert serial.startswith(f"arn:aws:iam::{ctx.account}:mfa/sim2real-behav-mfamk-{label}-"), (
        f"virtual MFA serial number lacks the account's mfa/<name> ARN shape ({len(serial)} chars)"
    )
    seed = created["Base32StringSeed"]
    if isinstance(seed, bytes):
        seed = seed.decode("ascii")
    for attempt in range(3):
        step = int(time.time() // _STEP_S)
        try:
            iam.enable_mfa_device(
                UserName=user, SerialNumber=serial,
                AuthenticationCode1=_totp(seed, step), AuthenticationCode2=_totp(seed, step + 1),
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAuthenticationCode" or attempt == 2:
                raise
        # Codes are valid only around their own step: retry with fresh ones on the next step.
        while int(time.time() // _STEP_S) == step:
            time.sleep(1)
    ctx.on_cleanup(_guarded(
        lambda s=serial: iam.deactivate_mfa_device(UserName=user, SerialNumber=s), "NoSuchEntity"
    ))
    return serial


def _converge(ctx, iam, user: str, serials: list[str]) -> None:
    """Poll the user's full device listing until it holds exactly ``serials``."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        listed = [d["SerialNumber"] for d in iam.list_mfa_devices(UserName=user)["MFADevices"]]
        if sorted(listed) == sorted(serials):
            return
        assert time.monotonic() < deadline, (
            f"ListMFADevices listed {len(listed)} device(s), not the {len(serials)} enabled ones"
        )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListMFADevices refuses a Marker it never issued with ValidationError, leaving the listing as it
    was, while the Marker a truncated page of the same user's devices issued returns the rest.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListMFADevices.html
    """
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    owner = ctx.unique_name("sim2real-behav-mfamk-")
    iam.create_user(UserName=owner, Tags=tag)
    ctx.on_cleanup(_guarded(lambda: iam.delete_user(UserName=owner), "NoSuchEntity"))

    owner_devices = [_add_device(ctx, iam, owner, label, tag) for label in ("a1", "a2")]
    _converge(ctx, iam, owner, owner_devices)

    first = iam.list_mfa_devices(UserName=owner, MaxItems=1)
    assert first.get("IsTruncated") is True and len(first["MFADevices"]) == 1, (
        f"first page: IsTruncated={first.get('IsTruncated')!r}, {len(first['MFADevices'])} devices"
    )
    marker = first.get("Marker")
    assert isinstance(marker, str) and marker, "truncated first page carried no Marker"

    code, message = _refusal(
        lambda: iam.list_mfa_devices(UserName=owner, MaxItems=1, Marker="never-issued-by-this-list")
    )
    assert (code, message) == ("ValidationError", "Invalid Marker."), (
        f"an unissued Marker was answered {code!r} {message!r}, "
        "expected ('ValidationError', 'Invalid Marker.')"
    )

    # The refused call changed nothing: the full listing still holds both devices.
    after = iam.list_mfa_devices(UserName=owner)["MFADevices"]
    assert sorted(d["SerialNumber"] for d in after) == sorted(owner_devices), (
        f"after the refusal the listing holds {len(after)} device(s), expected the 2 enabled ones"
    )

    # Positive control: the issued Marker on the same request returns the remaining device.
    second = iam.list_mfa_devices(UserName=owner, MaxItems=1, Marker=marker)
    paged = [d["SerialNumber"] for d in first["MFADevices"] + second["MFADevices"]]
    assert second.get("IsTruncated") is False and sorted(paged) == sorted(owner_devices), (
        f"the issuing listing's next page: IsTruncated={second.get('IsTruncated')!r}, "
        f"{sum(s in owner_devices for s in paged)} of 2 devices across both pages"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
