"""role-max-session-duration-survives-description-updates-and-caps-assume-role-rejected."""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-max-session-duration-survives-description-updates-and-caps-assume-role-rejected"
GROUP = "errors"
SERVICES = ["iam"]

CEILING_S = 7200


def _delete_tolerating(undo, *missing: str):
    """Cleanup for ``undo()``; returns quietly only on the resource's not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _go


def _rejection(fn):
    """The (code, message) pair ``fn`` is refused with; an accepted call raises.

    An unrecognised-key answer is retried a few times, since it speaks of the key's propagation."""
    for attempt in range(8):
        try:
            reply = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidClientTokenId" and attempt < 7:
                time.sleep(1.5)
                continue
            return err["Code"], err["Message"]
        raise AssertionError(f"the request should have been refused; it returned {reply!r}")


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _settled(ctx, fn, what: str, streak: int = 3):
    """``fn()``'s result once it succeeds ``streak`` times running; a new key or grant can be
    honoured by one request and refused by the next while it propagates. Raises at the bound."""
    deadline = time.monotonic() + _bounded(ctx, 90)
    wait, run_of, last = 1.0, 0, None
    while True:
        try:
            last = fn()
            run_of += 1
            if run_of >= streak:
                return last
            wait = 1.0
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            run_of = 0
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what}: still {code!r} when the wait ran out") from exc
            wait = min(wait * 1.5, 2.0)
        time.sleep(wait)


def _session_length(creds) -> float:
    return (creds["Expiration"] - datetime.now(timezone.utc)).total_seconds()


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A MaxSessionDuration set at CreateRole survives UpdateRole and UpdateRoleDescription calls
    that omit it, and caps AssumeRole: exactly that many seconds is granted, one more is refused
    until the role's own ceiling is raised.
    """
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-msd-role-")
    caller = ctx.unique_name("sim2real-msd-user-")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role}"

    made = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }]}),
        MaxSessionDuration=CEILING_S,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_delete_tolerating(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert made["Arn"] == role_arn, f"CreateRole returned ARN {made['Arn']!r}, expected {role_arn!r}"

    iam.update_role(RoleName=role, Description="first description")
    iam.update_role_description(RoleName=role, Description="second description")
    stored = iam.get_role(RoleName=role)["Role"]
    assert (stored["MaxSessionDuration"], stored.get("Description")) == (
        CEILING_S, "second description"
    ), (
        "after description-only updates GetRole reads "
        f"{(stored['MaxSessionDuration'], stored.get('Description'))!r}"
    )

    # A user's long-term key, so the sessions below are not chained from another role session.
    iam.create_user(UserName=caller, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_delete_tolerating(lambda: iam.delete_user(UserName=caller), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=caller,
        PolicyName="assume-one-role",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn,
        }]}),
    )
    ctx.on_cleanup(_delete_tolerating(
        lambda: iam.delete_user_policy(UserName=caller, PolicyName="assume-one-role"),
        "NoSuchEntity",
    ))
    key = iam.create_access_key(UserName=caller)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_delete_tolerating(
        lambda: iam.delete_access_key(UserName=caller, AccessKeyId=key_id), "NoSuchEntity"
    ))
    sts = ctx.client("sts", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })

    _settled(ctx, sts.get_caller_identity, "the caller's new access key")
    granted = _settled(ctx, lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="at-ceiling", DurationSeconds=CEILING_S,
    ), "AssumeRole at the role's MaxSessionDuration", streak=1)
    length = _session_length(granted["Credentials"])
    assert CEILING_S - 120 <= length <= CEILING_S + 60, (
        f"a session requested for {CEILING_S}s expires in {length:.0f}s"
    )

    over = CEILING_S + 1
    got = _rejection(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="over-ceiling", DurationSeconds=over,
    ))
    assert got == (
        "ValidationError",
        "The requested DurationSeconds exceeds the MaxSessionDuration set for this role.",
    ), f"AssumeRole one second over the ceiling gave {got!r}"

    iam.update_role(RoleName=role, MaxSessionDuration=CEILING_S + 3600)
    raised = iam.get_role(RoleName=role)["Role"]["MaxSessionDuration"]
    assert raised == CEILING_S + 3600, f"after raising the ceiling GetRole reads {raised!r}"

    def over_once_raised():
        try:
            return sts.assume_role(
                RoleArn=role_arn, RoleSessionName="over-ceiling", DurationSeconds=over,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationError", "InvalidClientTokenId"):
                raise
            return None

    deadline = time.monotonic() + _bounded(ctx, 60)
    while True:
        later = over_once_raised()
        if later is not None or time.monotonic() >= deadline:
            break
        time.sleep(1.5)
    assert later is not None, f"AssumeRole for {over}s stayed refused after the ceiling was raised"
    length = _session_length(later["Credentials"])
    assert over - 120 <= length <= over + 60, (
        f"a session requested for {over}s expires in {length:.0f}s"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
