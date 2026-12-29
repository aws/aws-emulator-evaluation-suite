"""resource-tag-condition-denies-get-connection-until-tagged-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-condition-denies-get-connection-until-tagged-rejected"
GROUP = "cross-service"
SERVICES = ["codeconnections", "iam", "sts"]

_DENIED = "AccessDeniedException"
_SESSION = "sim2real-tag-scope"
_GATE_KEY = "sim2real-reader"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assume(ctx, role_arn: str):
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName=_SESSION, DurationSeconds=900
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    return ctx.client("codeconnections", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _read_once_allowed(reader, arn: str) -> dict:
    """GetConnection through ``reader``, retrying only the denial a new grant shows while it settles."""
    for attempt in range(10):
        try:
            return reader.get_connection(ConnectionArn=arn)["Connection"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _DENIED or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _make(ctx, admin, name: str, extra: list[dict]) -> str:
    arn = admin.create_connection(
        ProviderType="GitLab", ConnectionName=name,
        Tags=[{"Key": "sim2real", "Value": "tag-scope"}, *extra],
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: admin.delete_connection(ConnectionArn=a),
                             "ResourceNotFoundException"))
    return arn


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A role allowed GetConnection only where aws:ResourceTag matches reads the tagged
    connection, is refused the one without the tag, and reads that one once the tag is added.
    """
    iam = ctx.client("iam")
    admin = ctx.client("codeconnections")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    gate_value = ctx.unique_name("team-")

    open_name = ctx.unique_name("sim2real-cct-")
    open_arn = _make(ctx, admin, open_name, [{"Key": _GATE_KEY, "Value": gate_value}])
    closed_name = ctx.unique_name("sim2real-ccu-")
    closed_arn = _make(ctx, admin, closed_name, [])

    role = ctx.unique_name("sim2real-cctag-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]}
    iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "tag-scope"}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-by-tag", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "codeconnections:GetConnection",
            "Resource": f"arn:{partition}:codeconnections:{ctx.region}:{ctx.account}:connection/*",
            "Condition": {"StringEquals": {f"aws:ResourceTag/{_GATE_KEY}": gate_value}},
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-by-tag"), "NoSuchEntity"
    ))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]
    reader = _assume(ctx, role_arn)

    seen = _read_once_allowed(reader, open_arn)
    assert (seen["ConnectionArn"], seen["ConnectionName"]) == (open_arn, open_name), (
        f"the tagged connection read as {seen!r}"
    )

    try:
        leaked = reader.get_connection(ConnectionArn=closed_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the untagged connection was readable through the role: {leaked!r}")
    principal = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    expected = (
        _DENIED,
        f"User: {principal} is not authorized to perform: codeconnections:GetConnection on "
        f"resource: {closed_arn} because no identity-based policy allows the "
        f"codeconnections:GetConnection action",
    )
    assert got == expected, f"reading the untagged connection answered {got!r}, expected {expected!r}"

    untouched = admin.get_connection(ConnectionArn=closed_arn)["Connection"]
    assert (untouched["ConnectionName"], untouched["ConnectionStatus"]) == (closed_name, "PENDING"), (
        f"the refused read changed the untagged connection to {untouched!r}"
    )

    admin.tag_resource(ResourceArn=closed_arn, Tags=[{"Key": _GATE_KEY, "Value": gate_value}])
    deadline = time.monotonic() + 60.0
    while True:
        now_tags = {t["Key"]: t["Value"]
                    for t in admin.list_tags_for_resource(ResourceArn=closed_arn)["Tags"]}
        if now_tags.get(_GATE_KEY) == gate_value or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert now_tags.get(_GATE_KEY) == gate_value, f"the added tag reads back as {now_tags!r}"
    opened = _read_once_allowed(reader, closed_arn)
    assert (opened["ConnectionArn"], opened["ConnectionName"]) == (closed_arn, closed_name), (
        f"once tagged, the connection read as {opened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
