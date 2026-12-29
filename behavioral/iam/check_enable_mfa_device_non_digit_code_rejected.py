"""enable-mfa-device-non-digit-code-rejected."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enable-mfa-device-non-digit-code-rejected"
GROUP = "mfa-devices"
SERVICES = ["iam"]

_STEP_S = 30


def _code_at(secret: bytes, counter: int) -> str:
    """The six-digit RFC 6238 code (HMAC-SHA1) of ``secret`` for time step ``counter``."""
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _undo(fn, *gone: str):
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _assigned_serials(iam, user: str) -> list:
    pages = iam.get_paginator("list_mfa_devices").paginate(UserName=user)
    return [d["SerialNumber"] for page in pages for d in page["MFADevices"]]


def _enable_with_fresh_codes(iam, user: str, serial: str, secret: bytes) -> None:
    """Enable with the previous and current step's codes; once more after the step rolls over."""
    for attempt in range(2):
        counter = int(time.time()) // _STEP_S
        try:
            iam.enable_mfa_device(
                UserName=user, SerialNumber=serial,
                AuthenticationCode1=_code_at(secret, counter - 1),
                AuthenticationCode2=_code_at(secret, counter),
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAuthenticationCode" or attempt:
                raise
        # A code pair straddling a step boundary is not a result: wait for the next step.
        for _ in range(_STEP_S + 5):
            if int(time.time()) // _STEP_S != counter:
                break
            time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """EnableMFADevice refuses an AuthenticationCode1 holding a letter with ValidationError and assigns
    nothing; the same device and user then accept two six-digit codes and list the device.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-iam-mfa-")
    tagged = [{"Key": "sim2real", "Value": CHECK}]

    iam.create_user(UserName=user, Tags=tagged)
    ctx.on_cleanup(_undo(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))

    device = iam.create_virtual_mfa_device(VirtualMFADeviceName=user, Tags=tagged)[
        "VirtualMFADevice"
    ]
    serial = device["SerialNumber"]
    ctx.on_cleanup(_undo(
        lambda s=serial: iam.delete_virtual_mfa_device(SerialNumber=s), "NoSuchEntity"
    ))
    ctx.on_cleanup(_undo(
        lambda u=user, s=serial: iam.deactivate_mfa_device(UserName=u, SerialNumber=s),
        "NoSuchEntity",
    ))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:mfa/{re.escape(user)}", serial), (
        f"CreateVirtualMFADevice returned SerialNumber {serial!r}"
    )
    secret = base64.b32decode(device["Base32StringSeed"])

    counter = int(time.time()) // _STEP_S
    digits = _code_at(secret, counter)
    lettered = digits[:5] + "a"
    code, message = _refusal(lambda: iam.enable_mfa_device(
        UserName=user, SerialNumber=serial,
        AuthenticationCode1=lettered, AuthenticationCode2=digits,
    ))
    assert (code, message) == ("ValidationError", (
        "The specified value for authenticationCode is invalid. "
        "It must be a six-digit decimal number."
    )), (
        f"AuthenticationCode1 with a letter answered {code!r}: {message!r}"
    )
    after_refusal = _assigned_serials(iam, user)
    assert after_refusal == [], f"the refused request left MFA devices {after_refusal!r}"

    _enable_with_fresh_codes(iam, user, serial, secret)
    assigned: list = []
    for _ in range(10):  # a new assignment can take a moment to list
        assigned = _assigned_serials(iam, user)
        if assigned:
            break
        time.sleep(2)
    assert assigned == [serial], f"after enabling, the user lists MFA devices {assigned!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
