"""put-item-return-consumed-capacity-condition-deny-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-item-return-consumed-capacity-condition-deny-rejected"
GROUP = "identity-policy-conditions"
SERVICES = ["dynamodb", "iam", "sts"]

_POLICY_NAME = "capacity-reporting-guard"
_TAGS = [{"Key": "sim2real", "Value": "return-consumed-capacity-condition"}]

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


def _once_granted(fn, budget_s: float, what: str):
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


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An identity-policy Deny on dynamodb:ReturnConsumedCapacity refuses only the PutItem that asks
    for TOTAL capacity and stores nothing; the same put without it, or with NONE, is written, and a
    GetItem asking for TOTAL is still served because the Deny names PutItem alone.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazondynamodb.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/specifying-conditions.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    table = ctx.unique_name("sim2real-xsvc-rcc-")
    role = ctx.unique_name("sim2real-xsvc-rcc-role-")

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
         "Resource": table_arn},
        {"Effect": "Deny", "Action": "dynamodb:PutItem", "Resource": table_arn,
         "Condition": {"StringEquals": {"dynamodb:ReturnConsumedCapacity": ["TOTAL", "INDEXES"]}}},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    assumed = _once_granted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="capacity-guard"),
        _remaining(ctx, 120.0), "AssumeRole on the new role")
    creds = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    guarded = ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})

    def stored(pk: str):
        return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")

    _once_granted(
        lambda: guarded.put_item(TableName=table, Item={"pk": {"S": "plain"}, "v": {"N": "1"}}),
        _remaining(ctx, 150.0), "PutItem without ReturnConsumedCapacity")
    assert stored("plain") == {"pk": {"S": "plain"}, "v": {"N": "1"}}, (
        f"the put without ReturnConsumedCapacity reads back as {stored('plain')!r}")

    none_put = guarded.put_item(TableName=table, Item={"pk": {"S": "none"}, "v": {"N": "2"}},
                                ReturnConsumedCapacity="NONE")
    assert "ConsumedCapacity" not in none_put, (
        f"a put asking for NONE returned ConsumedCapacity {none_put.get('ConsumedCapacity')!r}")
    assert stored("none") == {"pk": {"S": "none"}, "v": {"N": "2"}}, (
        f"the put with ReturnConsumedCapacity NONE reads back as {stored('none')!r}")

    code, message = _refused(lambda: guarded.put_item(
        TableName=table, Item={"pk": {"S": "total"}, "v": {"N": "3"}},
        ReturnConsumedCapacity="TOTAL"))
    assert code == "AccessDeniedException" and message.startswith("User: ") and (
        " is not authorized to perform: dynamodb:PutItem on resource: " in message) and (
        message.endswith(" with an explicit deny in an identity-based policy")), (
        f"the put asking for TOTAL gave {code} {message.replace(session_arn, '<session>')!r}, "
        "expected AccessDeniedException with the explicit identity-policy deny message")
    assert stored("total") is None, (
        f"the refused put was written anyway: {stored('total')!r}")

    read = guarded.get_item(TableName=table, Key={"pk": {"S": "plain"}}, ConsistentRead=True,
                            ReturnConsumedCapacity="TOTAL")
    assert read.get("Item") == {"pk": {"S": "plain"}, "v": {"N": "1"}}, (
        f"GetItem asking for TOTAL returned {read.get('Item')!r}")
    consumed = read.get("ConsumedCapacity", {})
    assert consumed.get("TableName") == table and consumed.get("CapacityUnits") == 1.0, (
        f"a strongly consistent read of a small item reported {consumed!r}, expected 1.0 unit")

    retried = guarded.put_item(TableName=table, Item={"pk": {"S": "total"}, "v": {"N": "3"}},
                               ReturnConsumedCapacity="NONE")
    assert "ConsumedCapacity" not in retried, (
        f"the retried put asking for NONE returned {retried.get('ConsumedCapacity')!r}")
    assert stored("total") == {"pk": {"S": "total"}, "v": {"N": "3"}}, (
        f"the same put without the denied capacity request reads back as {stored('total')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
