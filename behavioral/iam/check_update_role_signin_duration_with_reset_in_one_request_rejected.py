"""update-role-signin-duration-with-reset-in-one-request-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-role-signin-duration-with-reset-in-one-request-rejected"
GROUP = "validation"
SERVICES = ["iam"]

_HELD = 7200
_REQUESTED = 28800
_AFTER_RESET = 3600  # the reset returns the role to the one-hour value
_REFUSAL = (
    "InvalidInput",
    "MaxSigninSessionDuration and ResetMaxSigninSessionDuration cannot both be specified.",
)


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _cleanup_role(iam, name: str):
    def undo() -> None:
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    return undo


def _list_item(iam, prefix: str, name: str, accept, budget_s: float = 60.0) -> dict:
    """The role's ListRoles item under ``prefix`` once ``accept(item)`` holds."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        found = [
            r
            for page in iam.get_paginator("list_roles").paginate(PathPrefix=prefix)
            for r in page["Roles"]
            if r["RoleName"] == name
        ]
        if found:
            last = found[0]
            if accept(last):
                return last
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRoles did not converge within {budget_s}s; last item {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateRole refuses a sign-in session duration together with its reset and keeps the held value
    on GetRole and ListRoles; the reset alone returns it to one hour, a value alone sets it.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateRole.html
    """
    iam = ctx.client("iam")
    seg = ctx.unique_name("sim2real-behav-signin")
    path = f"/{seg}/"
    role = f"{seg}-role"

    iam.create_role(
        RoleName=role,
        Path=path,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        MaxSigninSessionDuration=_HELD,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_cleanup_role(iam, role))
    held = iam.get_role(RoleName=role)["Role"].get("MaxSigninSessionDuration")
    assert held == _HELD, f"GetRole MaxSigninSessionDuration after create was {held!r}, expected {_HELD}"

    got = _error(lambda: iam.update_role(
        RoleName=role, MaxSigninSessionDuration=_REQUESTED, ResetMaxSigninSessionDuration=True,
    ))
    assert got == _REFUSAL, f"a value with its reset in one UpdateRole answered {got!r}, expected {_REFUSAL!r}"

    kept = iam.get_role(RoleName=role)["Role"].get("MaxSigninSessionDuration")
    assert kept == _HELD, f"the refused update changed GetRole MaxSigninSessionDuration to {kept!r}"
    item = _list_item(iam, path, role, lambda r: True)
    assert item.get("MaxSigninSessionDuration") == _HELD, (
        f"after the refused update ListRoles shows MaxSigninSessionDuration "
        f"{item.get('MaxSigninSessionDuration')!r}, expected {_HELD}"
    )

    iam.update_role(RoleName=role, ResetMaxSigninSessionDuration=True)
    cleared = iam.get_role(RoleName=role)["Role"].get("MaxSigninSessionDuration")
    assert cleared == _AFTER_RESET, (
        f"after the reset GetRole MaxSigninSessionDuration was {cleared!r}, expected {_AFTER_RESET}"
    )
    _list_item(iam, path, role, lambda r: r.get("MaxSigninSessionDuration") == _AFTER_RESET)

    iam.update_role(RoleName=role, MaxSigninSessionDuration=_REQUESTED)
    applied = iam.get_role(RoleName=role)["Role"].get("MaxSigninSessionDuration")
    assert applied == _REQUESTED, (
        f"the same value sent without the reset left GetRole at {applied!r}, expected {_REQUESTED}"
    )
    _list_item(iam, path, role, lambda r: r.get("MaxSigninSessionDuration") == _REQUESTED)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
