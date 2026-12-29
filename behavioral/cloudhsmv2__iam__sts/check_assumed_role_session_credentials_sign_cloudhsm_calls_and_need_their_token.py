"""assumed-role-session-credentials-sign-cloudhsm-calls-and-need-their-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assumed-role-session-credentials-sign-cloudhsm-calls-and-need-their-token"
GROUP = "auth"
SERVICES = ["cloudhsmv2", "iam", "sts"]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_accepted(ctx, fn, pending_code: str):
    """``fn()`` once a new identity or permission is visible: retries only ``pending_code``."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != pending_code or attempt == 9:
                raise
            if left is not None and left < 60:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Session credentials from AssumeRole sign CloudHSM API calls under the role's policy,
    and the same key pair sent without its session token is refused as an invalid token.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-hsmsess-")
    session = ctx.unique_name("hsm-sess-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    assert created["Arn"] == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned a role ARN of an unexpected form: {created['Arn'].split(':')[-1]!r}"
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudhsm:DescribeClusters", "Resource": "*"}],
    }
    iam.put_role_policy(
        RoleName=role, PolicyName="describe-clusters", PolicyDocument=json.dumps(permissions)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-clusters"),
        "NoSuchEntity",
    ))

    issued = _until_accepted(
        ctx,
        lambda: sts.assume_role(RoleArn=created["Arn"], RoleSessionName=session),
        "AccessDenied",
    )
    keys = issued["Credentials"]
    assert keys["AccessKeyId"].startswith("ASIA"), (
        f"session key id has prefix {keys['AccessKeyId'][:4]!r}, expected 'ASIA'"
    )
    assert keys.get("SessionToken"), "AssumeRole returned no session token"
    session_arn = issued["AssumedRoleUser"]["Arn"]
    assert session_arn == f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session}", (
        f"assumed-role ARN has an unexpected form: {session_arn.split(':')[-1]!r}"
    )

    as_session = ctx.client("cloudhsmv2", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    listed = _until_accepted(ctx, lambda: as_session.describe_clusters(), "AccessDeniedException")
    assert isinstance(listed.get("Clusters"), list), (
        f"DescribeClusters under session credentials returned no Clusters list: {sorted(listed)!r}"
    )

    code, msg = _refusal(lambda: as_session.describe_backups())
    assert code == "AccessDeniedException", (
        f"DescribeBackups outside the role policy gave {code!r}, expected AccessDeniedException"
    )
    expected = (
        f"User: {session_arn} is not authorized to perform: cloudhsm:DescribeBackups "
        "because no identity-based policy allows the cloudhsm:DescribeBackups action"
    )
    assert msg == expected, f"denial message was {msg!r}, expected {expected!r}"

    whoami = ctx.client("sts", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    }).get_caller_identity()
    assert whoami["Arn"] == session_arn, (
        "the session credentials resolve to another principal than the assumed role"
    )

    tokenless = ctx.client("cloudhsmv2", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
    })
    code, msg = _refusal(lambda: tokenless.describe_clusters())
    assert code == "UnrecognizedClientException", (
        f"session key without its token gave {code!r}, expected UnrecognizedClientException"
    )
    assert msg == "The security token included in the request is invalid.", (
        f"session key without its token gave message {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
