"""list-types-without-list-types-permission-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-types-without-list-types-permission-denied"
GROUP = "auth"
SERVICES = ["cloudformation"]

PREFIX = "AWS::SQS::"
POLICY = "registry-read"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success is an AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer.get('TypeSummaries')!r}")


def _policy(*actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}],
    })


def _retry_denied(call, attempts: int = 10):
    """Retry ``call`` while a just-made IAM change is still refused, backing off from 2 s."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "AccessDenied" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _names(cfn) -> set:
    got = set()
    for page in cfn.get_paginator("list_types").paginate(
        Type="RESOURCE", Visibility="PUBLIC", Filters={"TypeNamePrefix": PREFIX}
    ):
        got.update(t["TypeName"] for t in page["TypeSummaries"])
    return got


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed DescribeType but not cloudformation:ListTypes gets AccessDenied from ListTypes;
    once the action is added to its policy, the same ListTypes lists what an allowed caller sees.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/grant-iam-permissions-for-hooks.html
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-lt-")
    session = "registry-reader"

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole answered an ARN that is not this role's: {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName=POLICY,
                        PolicyDocument=_policy("cloudformation:DescribeType"))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName=POLICY), "NoSuchEntity"))

    creds = _retry_denied(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"])
    # Temporary credentials: an ASIA-prefixed key id of 16 to 128 characters, a non-empty token.
    key_id, token = creds.get("AccessKeyId"), creds.get("SessionToken")
    shape = (isinstance(key_id, str) and bool(re.fullmatch(r"ASIA[A-Z0-9]{12,124}", key_id)),
             isinstance(token, str) and bool(token))
    assert shape == (True, True), (
        f"AssumeRole credentials (temporary key id form, non-empty session token) were {shape!r}"
    )
    as_role = ctx.client("cloudformation", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive control on the same session: the allowed registry read answers.
    queue = _retry_denied(lambda: as_role.describe_type(Type="RESOURCE", TypeName="AWS::SQS::Queue"))
    assert queue["TypeName"] == "AWS::SQS::Queue", f"DescribeType answered {queue.get('TypeName')!r}"

    allowed = _names(cfn)
    assert "AWS::SQS::Queue" in allowed, f"an allowed ListTypes under {PREFIX} gave {sorted(allowed)!r}"

    got = _refusal(lambda: as_role.list_types(
        Type="RESOURCE", Visibility="PUBLIC", Filters={"TypeNamePrefix": PREFIX}))
    expected = (
        "AccessDenied",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{session} is not authorized to "
        "perform: cloudformation:ListTypes because no identity-based policy allows the "
        "cloudformation:ListTypes action",
    )
    assert got == expected, f"ListTypes without the action: expected {expected!r}, got {got!r}"

    iam.put_role_policy(RoleName=role, PolicyName=POLICY, PolicyDocument=_policy(
        "cloudformation:DescribeType", "cloudformation:ListTypes"))
    granted = _retry_denied(lambda: _names(as_role))
    assert granted == allowed, (
        f"after the grant the role lists {sorted(granted)!r}, the caller lists {sorted(allowed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
