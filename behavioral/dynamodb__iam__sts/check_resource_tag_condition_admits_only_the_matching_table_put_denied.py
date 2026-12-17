"""resource-tag-condition-admits-only-the-matching-table-put-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-tag-condition-admits-only-the-matching-table-put-denied"
GROUP = "identity-policy-conditions"
SERVICES = ["dynamodb", "iam", "sts"]

_POLICY_NAME = "tier-scoped-writer"
_TIER = "tier"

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


def _delete_table(ddb, name: str) -> None:
    """Start the delete; nothing else the check made depends on the table being gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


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
    """A PutItem grant on three tables conditioned on aws:ResourceTag writes only to the table whose
    tag carries the granted value; a table tagged with another value and one without the tag key
    are each refused with no identity-based policy allowing PutItem, and nothing is written there.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/attribute-based-access-control.html
    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/abac-implementation-ddb-tables.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    admitted = ctx.unique_name("sim2real-xsvc-abac-in-")
    other_tier = ctx.unique_name("sim2real-xsvc-abac-alt-")
    untiered = ctx.unique_name("sim2real-xsvc-abac-none-")
    role = ctx.unique_name("sim2real-xsvc-abac-role-")

    owner_tag = {"Key": "sim2real", "Value": "resource-tag-condition"}
    arns = {}
    for name, extra in ((admitted, [{"Key": _TIER, "Value": "ledger"}]),
                        (other_tier, [{"Key": _TIER, "Value": "archive"}]),
                        (untiered, [])):
        ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=[owner_tag, *extra])
        ctx.on_cleanup(lambda n=name: _delete_table(ddb, n))
    for name in (admitted, other_tier, untiered):
        ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        arns[name] = ddb.describe_table(TableName=name)["Table"]["TableArn"]

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[owner_tag])
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": sorted(arns.values()),
        "Condition": {"StringEquals": {f"aws:ResourceTag/{_TIER}": "ledger"}}}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    assumed = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="tier-writer"),
        _remaining(ctx, 120.0), "AssumeRole on the new role")
    creds = assumed["Credentials"]
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    writer = ctx.client("dynamodb", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})

    def put(table: str, pk: str):
        return writer.put_item(TableName=table, Item={"pk": {"S": pk}, "by": {"S": "writer"}})

    def stored(table: str, pk: str):
        return ddb.get_item(TableName=table, Key={"pk": {"S": pk}}, ConsistentRead=True).get("Item")

    _until_allowed(lambda: put(admitted, "first"), _remaining(ctx, 150.0),
                   "PutItem to the table tagged with the granted tier")
    assert stored(admitted, "first") == {"pk": {"S": "first"}, "by": {"S": "writer"}}, (
        f"the admitted put reads back as {stored(admitted, 'first')!r}")

    for table, what in ((other_tier, "the table tagged with another tier"),
                        (untiered, "the table without a tier tag")):
        code, message = _refused(lambda t=table: put(t, "first"))
        assert code == "AccessDeniedException" and message.startswith("User: ") and (
                " is not authorized to perform: dynamodb:PutItem on resource: " in message) and (
                message.endswith(" because no identity-based policy allows the "
                                 "dynamodb:PutItem action")), (
            f"the put to {what} gave {code} {message.replace(session_arn, '<session>')!r}, "
            "expected AccessDeniedException naming no identity-based policy allowing PutItem")
        assert stored(table, "first") is None, (
            f"the refused put to {what} was written anyway: {stored(table, 'first')!r}")

    again = put(admitted, "second")
    assert again["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"a second put to the admitted table answered {again['ResponseMetadata']!r}")
    assert stored(admitted, "second") == {"pk": {"S": "second"}, "by": {"S": "writer"}}, (
        f"the second admitted put reads back as {stored(admitted, 'second')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
