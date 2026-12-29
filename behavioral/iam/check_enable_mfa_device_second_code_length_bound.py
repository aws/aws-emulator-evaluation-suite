"""enable-mfa-device-second-code-length-bound."""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from email.utils import parsedate_to_datetime

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'enable-mfa-device-second-code-length-bound'
GROUP = 'validation'
SERVICES = ['iam']

_STEP_S = 30


def _code(seed_b32: bytes, counter: int) -> str:
    """The six-digit RFC 6238 code for time step ``counter`` of a base32 seed."""
    key = base64.b32decode(seed_b32)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _server_step(response) -> int:
    """The current time step by the clock of the service that answered ``response``."""
    date = response["ResponseMetadata"]["HTTPHeaders"]["date"]
    return int(parsedate_to_datetime(date).timestamp()) // _STEP_S


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _serials(iam, user: str) -> list:
    pages = iam.get_paginator("list_mfa_devices").paginate(UserName=user)
    return [d["SerialNumber"] for page in pages for d in page["MFADevices"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EnableMFADevice refuses a second code of seven or five digits with ValidationError and
    leaves the device unassigned; the same call with two six-digit device codes enables it."""
    iam = ctx.client("iam")
    unchecked = ctx.client("iam", config=Config(parameter_validation=False))
    user = ctx.unique_name("sim2real-behav-mfa2-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    iam.create_user(UserName=user, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    device = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=ctx.unique_name("sim2real-behav-mfa2-dev-"), Tags=tag
    )["VirtualMFADevice"]
    serial = device["SerialNumber"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_virtual_mfa_device(SerialNumber=serial),
                             "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda: iam.deactivate_mfa_device(UserName=user, SerialNumber=serial),
                             "NoSuchEntity"))
    seed = device["Base32StringSeed"]

    step = _server_step(iam.list_mfa_devices(UserName=user))
    first, second = _code(seed, step), _code(seed, step + 1)
    for bad, bound in ((second + "0", "less than or equal to 6"),
                       (second[:5], "greater than or equal to 6")):
        code, message = _refusal(lambda b=bad: unchecked.enable_mfa_device(
            UserName=user, SerialNumber=serial, AuthenticationCode1=first, AuthenticationCode2=b))
        assert code == "ValidationError", f"second code of {len(bad)} digits gave {code!r}: {message!r}"
        expected = ("1 validation error detected: Value at 'authenticationCode2' failed to "
                    f"satisfy constraint: Member must have length {bound}")
        assert message == expected, f"message: expected {expected!r}, got {message!r}"
    unassigned = _serials(iam, user)
    assert unassigned == [], f"refused enables left devices on the user: {len(unassigned)}"

    _enable(ctx, iam, user, serial, seed)
    for _ in range(10):  # the new assignment may take a moment to list
        assigned = _serials(iam, user)
        if assigned == [serial]:
            break
        time.sleep(2)
    assert assigned == [serial], f"after enabling, the user lists {len(assigned)} device(s)"


def _enable(ctx, iam, user: str, serial: str, seed: bytes, attempts: int = 3) -> None:
    """Enable with two consecutive codes; a refused code is retried once the time step rolls."""
    step = _server_step(iam.list_mfa_devices(UserName=user))
    for attempt in range(attempts):
        try:
            iam.enable_mfa_device(UserName=user, SerialNumber=serial,
                                  AuthenticationCode1=_code(seed, step),
                                  AuthenticationCode2=_code(seed, step + 1))
            return
        except ClientError as exc:
            left = ctx.time_left()
            if (exc.response["Error"]["Code"] != "InvalidAuthenticationCode"
                    or attempt == attempts - 1 or (left is not None and left < 90)):
                raise
        step = _next_step(iam, user, step)


def _next_step(iam, user: str, after: int, reads: int = 25) -> int:
    """Poll the service clock until its time step passes ``after``."""
    for _ in range(reads):
        step = _server_step(iam.list_mfa_devices(UserName=user))
        if step > after:
            return step
        time.sleep(2)
    raise AssertionError(f"the service clock did not reach a new {_STEP_S}-second step")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
