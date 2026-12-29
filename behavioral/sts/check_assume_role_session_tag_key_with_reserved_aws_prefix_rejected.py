"""assume-role-session-tag-key-with-reserved-aws-prefix-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assume-role-session-tag-key-with-reserved-aws-prefix-rejected"
GROUP = "session-tags"
SERVICES = ["sts"]

_RESERVED_MESSAGE = "Tag keys beginning with aws: are reserved for system use."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused; it returned {sorted(result)!r}")


def _assume_when_trusted(sts, **kwargs):
    """AssumeRole, waiting out the AccessDenied a just-created role answers until it propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session tag key beginning with aws: is reserved and AssumeRole refuses it, though the key
    pattern admits a colon; the same key without the reserved prefix is accepted.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_tags.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role_name = ctx.unique_name("sim2real-tagpfx-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    role_arn = role["Arn"]

    accepted = _assume_when_trusted(
        sts,
        RoleArn=role_arn,
        RoleSessionName="sim2real-tagpfx-ok",
        Tags=[{"Key": "app:team", "Value": "blue"}],
    )
    assert accepted["AssumedRoleUser"]["Arn"].endswith(
        f":assumed-role/{role_name}/sim2real-tagpfx-ok"
    ), f"the control session's ARN {accepted['AssumedRoleUser']['Arn']!r} names another session"

    got = _refusal(
        lambda: sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="sim2real-tagpfx-bad",
            Tags=[{"Key": "aws:team", "Value": "blue"}],
        )
    )
    assert got == ("InvalidParameterValue", _RESERVED_MESSAGE), (
        f"session tag key aws:team gave {got!r}, expected InvalidParameterValue "
        f"with {_RESERVED_MESSAGE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
