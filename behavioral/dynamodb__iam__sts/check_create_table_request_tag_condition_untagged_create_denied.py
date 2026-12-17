"""create-table-request-tag-condition-untagged-create-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-request-tag-condition-untagged-create-denied"
GROUP = "identity-policy-conditions"
SERVICES = ["dynamodb", "iam", "sts"]

_POLICY_NAME = "tagged-create-only"
_KEY = {"AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "BillingMode": "PAY_PER_REQUEST"}

# Refusals a new role or its fresh session credentials give until they propagate.
_PROPAGATING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")


def _remaining(ctx, cap_s: float) -> float:
    """cap_s, or less when the runner has less time left than that."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error fn raises; a success is an AssertionError naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {result!r}")


def _until_allowed(fn, budget_s: float, what: str):
    """fn() repeated while a new role's grant propagates: up to 10 tries with backoff."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _PROPAGATING or attempt == 9:
                raise
            if time.monotonic() + pause > deadline:
                raise AssertionError(f"{what} was still refused with {code} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"{what} never went through")


def _absent(ddb, name: str) -> bool:
    try:
        ddb.describe_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _delete_role(iam, role: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateTable grant conditioned on aws:RequestTag refuses a create that carries no tags or
    another tag value, and creates no table; the same create carrying the required tag succeeds
    and the new table lists that tag.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/attribute-based-access-control.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    prefix = ctx.unique_name("sim2real-xsvc-rqt-")
    role = ctx.unique_name("sim2real-xsvc-rqt-role-")
    untagged, mistagged, tagged = f"{prefix}-bare", f"{prefix}-other", f"{prefix}-ok"
    for name in (untagged, mistagged, tagged):
        ctx.on_cleanup(lambda n=name: _delete_table(ddb, n))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": "request-tag-condition"}])
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    scope = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{prefix}-*"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["dynamodb:CreateTable", "dynamodb:TagResource"],
        "Resource": scope,
        "Condition": {"StringEquals": {"aws:RequestTag/sim2real": "request-tag-condition"}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    assumed = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="tagged-creator"),
        _remaining(ctx, 120.0), "AssumeRole on the new role")
    creds = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    creator = ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})

    made = _until_allowed(
        lambda: creator.create_table(
            TableName=tagged, Tags=[{"Key": "sim2real", "Value": "request-tag-condition"}], **_KEY),
        _remaining(ctx, 150.0), "CreateTable carrying the required tag")
    assert made["TableDescription"]["TableName"] == tagged, (
        f"the tagged create described {made['TableDescription'].get('TableName')!r}")
    ddb.get_waiter("table_exists").wait(TableName=tagged, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    arn = ddb.describe_table(TableName=tagged)["Table"]["TableArn"]
    listed = ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]
    assert listed == [{"Key": "sim2real", "Value": "request-tag-condition"}], (
        f"the table created with the required tag lists {listed!r}")

    for name, extra, what in (
            (untagged, {}, "a create with no tags"),
            (mistagged, {"Tags": [{"Key": "sim2real", "Value": "elsewhere"}]},
             "a create with another tag value")):
        code, message = _refused(lambda n=name, e=extra: creator.create_table(TableName=n, **e, **_KEY))
        assert code == "AccessDeniedException" and message.startswith("User: ") and (
                " is not authorized to perform: dynamodb:CreateTable on resource: " in message) and (
                message.endswith(" because no identity-based policy allows the "
                                 "dynamodb:CreateTable action")), (
            f"{what} gave {code} {message.replace(session_arn, '<session>')!r}, expected "
            "AccessDeniedException naming no identity-based policy allowing CreateTable")
        assert _absent(ddb, name), f"{what} was refused, yet DescribeTable finds the table"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
