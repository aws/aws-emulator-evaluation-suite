"""session-policy-narrows-role-cloudhsm-permissions-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "session-policy-narrows-role-cloudhsm-permissions-denied"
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A session policy passed to AssumeRole intersects the role's cloudhsm:Describe* grant:
    the session keeps DescribeClusters and is refused DescribeBackups, which the role allows.
    """
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudhsm:Describe*", "Resource": "*"}],
    }
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    role = ctx.unique_name("sim2real-xsvc-hsmnarrow-")
    session = ctx.unique_name("hsm-narrow-")[:64]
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
    iam.put_role_policy(
        RoleName=role, PolicyName="describe-all", PolicyDocument=json.dumps(permissions)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe-all"),
        "NoSuchEntity",
    ))
    narrowing = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudhsm:DescribeClusters", "Resource": "*"}],
    }
    issued = _until_accepted(
        ctx,
        lambda: sts.assume_role(
            RoleArn=created["Arn"], RoleSessionName=session, Policy=json.dumps(narrowing)
        ),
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

    clusters = _until_accepted(
        ctx, lambda: as_session.describe_clusters(), "AccessDeniedException"
    )
    assert isinstance(clusters.get("Clusters"), list), (
        f"DescribeClusters inside both policies returned no Clusters list: {sorted(clusters)!r}"
    )

    code, msg = _refusal(lambda: as_session.describe_backups())
    assert code == "AccessDeniedException", (
        f"DescribeBackups outside the session policy gave {code!r}, expected AccessDeniedException"
    )
    expected = (
        f"User: {session_arn} is not authorized to perform: cloudhsm:DescribeBackups "
        "because no session policy allows the cloudhsm:DescribeBackups action"
    )
    assert msg == expected, f"denial message was {msg!r}, expected {expected!r}"

    plain = sts.assume_role(RoleArn=created["Arn"], RoleSessionName=session)["Credentials"]
    assert plain["AccessKeyId"].startswith("ASIA"), (
        f"un-narrowed session key id has prefix {plain['AccessKeyId'][:4]!r}, expected 'ASIA'"
    )
    assert plain.get("SessionToken"), "AssumeRole without a session policy returned no token"
    unnarrowed = ctx.client("cloudhsmv2", creds={
        "aws_access_key_id": plain["AccessKeyId"],
        "aws_secret_access_key": plain["SecretAccessKey"],
        "aws_session_token": plain["SessionToken"],
    })
    backups = unnarrowed.describe_backups()
    assert isinstance(backups.get("Backups"), list), (
        f"DescribeBackups in a session without the narrowing policy returned {sorted(backups)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
