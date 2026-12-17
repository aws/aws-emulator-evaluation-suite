"""scoped-credentials-of-an-mfa-session-token-keep-its-multi-factor-context."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scoped-credentials-of-an-mfa-session-token-keep-its-multi-factor-context"
GROUP = "scoped-sessions"
SERVICES = ["sts"]

_SESSION_S = 1800
_STEP_S = 30
#: Seconds into a new time step before its code is used, against small clock differences.
_STEP_MARGIN_S = 1.0
#: Seconds of the budget kept for the calls that follow a wait.
_CALL_RESERVE_S = 10.0
_POLICY = "list-buckets-with-mfa"
_LAYER_S = 900
_PROPAGATION = ("AccessDenied", "InvalidClientTokenId")


def _code(seed_b32: str, counter: int) -> str:
    """The six-digit RFC 6238 code a virtual MFA device shows for time step ``counter``."""
    key = base64.b32decode(seed_b32 + "=" * (-len(seed_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def _step() -> int:
    return int(time.time() // _STEP_S)


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _drop(fn) -> None:
    """Run a delete; only NoSuchEntity means the thing is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _until_served(ctx, fn, what: str, cap_s: float = 120.0):
    """Call ``fn`` until it succeeds; AccessDenied and InvalidClientTokenId are IAM propagation."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    delay = 1.0
    while True:
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATION or time.monotonic() > deadline:
                exc.add_note(f"{what} was never served")
                raise
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _wait_for_step_after(ctx, used: int) -> int:
    """Wait into the time step after ``used``, so its code has never been presented; fail at once
    when the check's budget ends before that step begins."""
    begins = (used + 1) * _STEP_S + _STEP_MARGIN_S
    left = ctx.time_left()
    if left is not None and begins - time.time() > left - _CALL_RESERVE_S:
        raise AssertionError(f"the check's budget ends before time step {used + 1} begins")
    while time.time() < begins:
        time.sleep(min(1.0, max(0.05, begins - time.time())))
    return _step()


def _with_fresh_code(ctx, call, seed_b32: str, used: int, what: str):
    """``call(code)`` with a code of a step after ``used``; a code that crossed a step boundary in
    flight is retried once more with the next step's code."""
    for attempt in range(3):
        used = _wait_for_step_after(ctx, used)
        try:
            return call(_code(seed_b32, used)), used
        except ClientError as exc:
            if attempt == 2 or exc.response["Error"]["Code"] not in ("AccessDenied", "InvalidAuthenticationCode"):
                exc.add_note(f"{what} refused three fresh codes")
                raise
    raise AssertionError("unreachable")


def _client(ctx, service: str, creds: dict):
    return ctx.client(service, creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetScopedCredentials keeps the calling session's context keys: a layer cut from a session token
    minted with a virtual MFA code still meets an aws:MultiFactorAuthPresent condition, while a layer
    cut from the same key's session minted without MFA is refused the action.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_getscopedcredentials.html
    """
    iam = ctx.client("iam")

    user_name = ctx.unique_name("sim2real-behav-smfa-")
    user_arn = iam.create_user(
        UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["User"]["Arn"]
    ctx.on_cleanup(lambda n=user_name: _drop(lambda: iam.delete_user(UserName=n)))

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sts:GetScopedCredentials", "Resource": "*"},
            {
                "Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
        ],
    }
    iam.put_user_policy(UserName=user_name, PolicyName=_POLICY, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda n=user_name: _drop(lambda: iam.delete_user_policy(UserName=n, PolicyName=_POLICY)))

    key = iam.create_access_key(UserName=user_name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(lambda n=user_name, k=key_id: _drop(lambda: iam.delete_access_key(UserName=n, AccessKeyId=k)))
    key_sts = ctx.client("sts", creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]})

    device = iam.create_virtual_mfa_device(
        VirtualMFADeviceName=ctx.unique_name("sim2real-behav-svmfa-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["VirtualMFADevice"]
    serial = device["SerialNumber"]
    ctx.on_cleanup(lambda s=serial: _drop(lambda: iam.delete_virtual_mfa_device(SerialNumber=s)))
    seed = device["Base32StringSeed"]
    seed_b32 = seed.decode() if isinstance(seed, bytes) else seed

    def _enable(code: str):
        """EnableMFADevice takes the codes of two consecutive steps: the previous one and ``code``."""
        return iam.enable_mfa_device(
            UserName=user_name, SerialNumber=serial,
            AuthenticationCode1=_code(seed_b32, _step() - 1), AuthenticationCode2=code,
        )

    _, used = _with_fresh_code(ctx, _enable, seed_b32, _step() - 1, "EnableMFADevice")
    ctx.on_cleanup(lambda n=user_name, s=serial: _drop(
        lambda: iam.deactivate_mfa_device(UserName=n, SerialNumber=s)))

    plain = _until_served(ctx, lambda: key_sts.get_session_token(DurationSeconds=_SESSION_S),
                          "GetSessionToken without MFA")["Credentials"]
    minted, used = _with_fresh_code(
        ctx,
        lambda code: key_sts.get_session_token(DurationSeconds=_SESSION_S, SerialNumber=serial, TokenCode=code),
        seed_b32, used, "GetSessionToken with the MFA code",
    )
    with_mfa = minted["Credentials"]

    layer = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
    }
    scoped = {}
    for label, creds in (("MFA", with_mfa), ("plain", plain)):
        caller = _client(ctx, "sts", creds)
        resp = _until_served(ctx, lambda c=caller: c.get_scoped_credentials(
            Policy=json.dumps(layer), DurationSeconds=_LAYER_S,
        ), f"GetScopedCredentials on the {label} session")
        assert resp["SessionInfo"]["Arn"] == user_arn, (
            f"the {label} layer names a session ARN other than its user's"
        )
        assert resp["ScopedPoliciesCount"] == 1, f"the {label} layer counts {resp['ScopedPoliciesCount']!r} layers"
        scoped[label] = resp["Credentials"]

    mfa_s3 = _client(ctx, "s3", scoped["MFA"])
    listed = _until_served(ctx, mfa_s3.list_buckets, "ListBuckets with the MFA session's layer")
    layer_owner = listed["Owner"]["ID"]
    assert "Buckets" in listed and layer_owner, "ListBuckets answered without Buckets or Owner"

    parent_owner = _client(ctx, "s3", with_mfa).list_buckets()["Owner"]["ID"]
    assert parent_owner == layer_owner, "the MFA session and its layer name other owners"

    plain_s3 = _client(ctx, "s3", scoped["plain"])
    try:
        plain_s3.list_buckets()
    except ClientError as exc:
        refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError("the plain session's layer was served ListBuckets without MFA")
    expected = (
        "AccessDenied",
        f"User: {user_arn} is not authorized to perform: s3:ListAllMyBuckets because no "
        "identity-based policy allows the s3:ListAllMyBuckets action",
    )
    assert refusal == expected, f"the plain session's layer was refused with {refusal!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
