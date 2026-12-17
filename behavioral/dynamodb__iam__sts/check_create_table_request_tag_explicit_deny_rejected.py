"""create-table-request-tag-explicit-deny-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-table-request-tag-explicit-deny-rejected"
GROUP = "tag-based-access"
SERVICES = ["dynamodb", "iam", "sts"]

MARK = {"Key": "sim2real", "Value": "create-table-request-tag-deny"}
POLICY_NAME = "create-by-stage-tag"


def _remaining(ctx, cap_s: float) -> float:
    """cap_s, or what the runner has left less a margin, whichever is smaller."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError call() raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _through_denial(call, budget_s: float, label: str):
    """call() retried through AccessDenied while an IAM change propagates (10 tries at most)."""
    stop = time.monotonic() + budget_s
    pause = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException") or attempt == 9:
                raise
            if time.monotonic() + pause > stop:
                raise AssertionError(f"{label} still answered {code} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{label} never went through")


def _drop_table(ddb, name: str) -> None:
    """Delete the table if it exists (once it leaves CREATING) and wait until it is gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return
        if code != "ResourceInUseException":
            raise
        ddb.get_waiter("table_exists").wait(
            TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _drop_role(iam, role: str) -> None:
    for undo in (lambda: iam.delete_role_policy(RoleName=role, PolicyName=POLICY_NAME),
                 lambda: iam.delete_role(RoleName=role)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _stage_tag(ddb, arn: str, budget_s: float) -> str:
    """The table's `stage` tag value once ListTagsOfResource reports one."""
    stop = time.monotonic() + budget_s
    while True:
        found = {t["Key"]: t["Value"] for t in ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]}
        if "stage" in found:
            return found["stage"]
        if time.monotonic() > stop:
            raise AssertionError(f"the table listed tags {sorted(found)!r} and no stage tag")
        time.sleep(2.0)


def _create(ddb, name: str, stage: str) -> dict:
    return ddb.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        Tags=[MARK, {"Key": "stage", "Value": stage}],
    )["TableDescription"]


def _role_client(ctx, iam, sts, name: str, statements: list):
    """A dynamodb client acting as a new role holding the given inline statements."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[MARK])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    iam.put_role_policy(RoleName=name, PolicyName=POLICY_NAME, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    session = _through_denial(
        lambda: sts.assume_role(RoleArn=arn, RoleSessionName="tagged-creator"),
        _remaining(ctx, 120.0), "AssumeRole on a new role")
    keys = session["Credentials"]
    client = ctx.client("dynamodb", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"]})
    return client, session["AssumedRoleUser"]["Arn"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Deny on CreateTable conditioned on aws:RequestTag/stage refuses a create carrying that tag
    value and creates nothing; another value passes, as does the same create by a role without the Deny.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/abac-example-use-cases.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    prefix = ctx.unique_name("sim2real-xsvc-abac-")
    open_name, frozen_name = f"{prefix}-open", f"{prefix}-frozen"
    scope = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{prefix}*"
    frozen_arn = f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{frozen_name}"

    allow = {"Effect": "Allow", "Resource": scope, "Action": [
        "dynamodb:CreateTable", "dynamodb:TagResource", "dynamodb:DescribeTable"]}
    deny = {"Effect": "Deny", "Resource": scope, "Action": "dynamodb:CreateTable",
            "Condition": {"StringEquals": {"aws:RequestTag/stage": "frozen"}}}
    guarded, caller = _role_client(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-abac-deny-"),
                                   [allow, deny])
    plain, _ = _role_client(ctx, iam, sts, ctx.unique_name("sim2real-xsvc-abac-plain-"), [allow])

    ctx.on_cleanup(lambda: _drop_table(ddb, open_name))
    made = _through_denial(lambda: _create(guarded, open_name, "open"),
                           _remaining(ctx, 150.0), "CreateTable tagged stage=open")
    assert made["TableName"] == open_name, f"CreateTable returned table {made['TableName']!r}"
    ddb.get_waiter("table_exists").wait(TableName=open_name,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    assert _stage_tag(ddb, made["TableArn"], _remaining(ctx, 60.0)) == "open", (
        "the table created with stage=open does not carry that tag value")

    ctx.on_cleanup(lambda: _drop_table(ddb, frozen_name))
    code, msg = _refused(lambda: _create(guarded, frozen_name, "frozen"))
    msg = msg.replace(caller, "<session>").replace(frozen_arn, "<table>")
    want = ("User: <session> is not authorized to perform: dynamodb:CreateTable on resource: "
            "<table> with an explicit deny in an identity-based policy")
    assert (code, msg) == ("AccessDeniedException", want), (
        f"CreateTable tagged stage=frozen gave {code} {msg!r} (session and table masked); "
        f"expected AccessDeniedException {want!r}")
    code, msg = _refused(lambda: ddb.describe_table(TableName=frozen_name))
    msg = msg.replace(frozen_name, "<name>")
    want = "Requested resource not found: Table: <name> not found"
    assert (code, msg) == ("ResourceNotFoundException", want), (
        f"after the denied create, DescribeTable gave {code} {msg!r} (name masked); expected "
        f"ResourceNotFoundException for a table that was never created")

    again = _through_denial(lambda: _create(plain, frozen_name, "frozen"),
                            _remaining(ctx, 150.0), "CreateTable tagged stage=frozen without a Deny")
    assert again["TableName"] == frozen_name, f"CreateTable returned {again['TableName']!r}"
    ddb.get_waiter("table_exists").wait(TableName=frozen_name,
                                        WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    assert _stage_tag(ddb, again["TableArn"], _remaining(ctx, 60.0)) == "frozen", (
        "the table the role without a Deny created does not carry stage=frozen")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
