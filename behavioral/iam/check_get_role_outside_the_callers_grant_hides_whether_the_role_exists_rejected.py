"""get-role-outside-the-callers-grant-hides-whether-the-role-exists-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-role-outside-the-callers-grant-hides-whether-the-role-exists-rejected"
GROUP = "errors"
SERVICES = ["iam"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

# A denial may end with a pointer to its authorization details, which names a per-request id.
_POINTER = re.compile(
    r"\. Go to \S+ for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: \S+$"
)


def _gone_ok(undo, *codes: str):
    """A cleanup calling ``undo()`` that tolerates only the given not-found codes."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _call


def _refusal(fn):
    """(code, message) ``fn`` is refused with, minus any details pointer; success raises.

    An unrecognised-key answer is retried a few times, since it speaks of the key's propagation."""
    for attempt in range(8):
        try:
            answer = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidClientTokenId" and attempt < 7:
                time.sleep(1.5)
                continue
            return err["Code"], _POINTER.sub("", err["Message"])
        raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _left(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _settled(ctx, fn, cap_s: float, what: str, streak: int = 3):
    """``fn()``'s result once it succeeds ``streak`` times running; a new key or grant can be
    honoured by one request and refused by the next while it propagates. Raises at the bound."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    nap, run_of, last = 1.0, 0, None
    while True:
        try:
            last = fn()
            run_of += 1
            if run_of >= streak:
                return last
            nap = 1.0
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            run_of = 0
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what} still refused with {code!r} at the bound") from exc
            nap = min(nap * 1.5, 2.0)
        time.sleep(nap)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A caller granted GetRole on role/<prefix>* reads a missing name under the prefix as
    NoSuchEntity, but outside the grant gets the same AccessDenied for a missing and an existing
    role, so a refused caller learns nothing about which roles exist.
    """
    iam = ctx.client("iam")
    prefix = ctx.unique_name("sim2real-grole-")
    granted = f"{prefix}-live"
    missing_inside = f"{prefix}-absent"
    elsewhere = ctx.unique_name("sim2real-grole-other-")
    missing_outside = ctx.unique_name("sim2real-grole-none-")
    caller = f"{prefix}-caller"

    for role in (granted, elsewhere):
        iam.create_role(
            RoleName=role, AssumeRolePolicyDocument=_TRUST,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    iam.create_user(UserName=caller, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_user(UserName=caller), "NoSuchEntity"))
    iam.put_user_policy(
        UserName=caller,
        PolicyName="read-prefixed-roles",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": "iam:GetRole",
            "Resource": f"arn:aws:iam::{ctx.account}:role/{prefix}*",
        }]}),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_user_policy(UserName=caller, PolicyName="read-prefixed-roles"),
        "NoSuchEntity",
    ))
    key = iam.create_access_key(UserName=caller)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_access_key(UserName=caller, AccessKeyId=key_id), "NoSuchEntity"
    ))
    signed = ctx.client("iam", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"],
    })

    role = _settled(ctx, lambda: signed.get_role(RoleName=granted)["Role"], 90,
                          "GetRole on the role inside the grant")
    assert role["RoleName"] == granted, f"the signed GetRole returned RoleName {role['RoleName']!r}"

    got = _refusal(lambda: signed.get_role(RoleName=missing_inside))
    assert got == ("NoSuchEntity", f"The role with name {missing_inside} cannot be found."), (
        f"GetRole on a missing name inside the grant gave {got!r}"
    )

    def denied(name: str) -> tuple:
        return ("AccessDenied", (
            f"User: arn:aws:iam::{ctx.account}:user/{caller} is not authorized to perform: "
            f"iam:GetRole on resource: role {name} because no identity-based policy allows the "
            "iam:GetRole action"
        ))

    got = _refusal(lambda: signed.get_role(RoleName=missing_outside))
    assert got == denied(missing_outside), f"GetRole on a missing name outside the grant gave {got!r}"
    got = _refusal(lambda: signed.get_role(RoleName=elsewhere))
    assert got == denied(elsewhere), f"GetRole on an existing role outside the grant gave {got!r}"

    # The account's own principal still reads the role the caller was refused.
    seen = iam.get_role(RoleName=elsewhere)["Role"]
    assert seen["RoleName"] == elsewhere, f"GetRole as the account read {seen['RoleName']!r}"

    iam.delete_role(RoleName=granted)

    def after_delete():
        """("gone", message) once GetRole answers NoSuchEntity, else ("readable", the role)."""
        try:
            return "readable", signed.get_role(RoleName=granted)["Role"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchEntity":
                return "gone", exc.response["Error"]["Message"]
            if code == "InvalidClientTokenId":
                return "key-unknown", code
            raise

    deadline = time.monotonic() + _left(ctx, 60)
    while True:
        state, message = after_delete()
        if state == "gone" or time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    assert state == "gone", f"GetRole still served the deleted role at the bound: {message!r}"
    assert message == f"The role with name {granted} cannot be found.", (
        f"GetRole on the deleted role inside the grant answered {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
