"""return-values-none-condition-denies-all-old-on-condition-check-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "return-values-none-condition-denies-all-old-on-condition-check-rejected"
GROUP = "iam-conditions"
SERVICES = ["dynamodb"]

INLINE_POLICY = "return-values-none"
_UNKNOWN_SESSION = ("UnrecognizedClientException",
                    "The security token included in the request is invalid.")
_NOT_ALLOWED = " because no identity-based policy allows the dynamodb:{} action"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn) -> tuple:
    """(code, message) ``fn`` is refused with; raises AssertionError if it is accepted."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    resp = {k: v for k, v in resp.items() if k != "ResponseMetadata"}
    raise AssertionError(f"expected the transaction to be denied, but it committed: {resp!r}")


def _past_iam_lag(fn, label: str, lagging, tries: int = 10):
    """Run ``fn``, retrying with backoff only while ``lagging(code, message)`` marks the refusal a
    fresh role or policy gives before IAM propagates it; ``tries`` at most."""
    wait = 1.0
    for i in range(tries):
        try:
            return fn()
        except ClientError as exc:
            seen = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message") or "")
            if not lagging(*seen) or i == tries - 1:
                raise AssertionError(f"{label}: {seen!r}") from exc
        time.sleep(wait)
        wait = min(wait * 2, 16.0)
    raise AssertionError(f"{label}: not attempted")


def _txn(table: str, guard_key: dict, item: dict, return_values: str) -> list:
    """A ConditionCheck on the guard item beside a Put of ``item``."""
    return [
        {"ConditionCheck": {
            "TableName": table, "Key": guard_key,
            "ConditionExpression": "attribute_exists(#k)",
            "ExpressionAttributeNames": {"#k": "acct"},
            "ReturnValuesOnConditionCheckFailure": return_values,
        }},
        {"Put": {"TableName": table, "Item": item}},
    ]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An Allow conditioned on dynamodb:ReturnValues=NONE (IfExists) denies a transaction whose
    ConditionCheck asks for ALL_OLD on failure, and its Put is not applied; with NONE it commits.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    runner_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = runner_arn.split(":")[1]

    table = ctx.unique_name("sim2real-rvnone-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "acct", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "acct", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    guard = {"acct": {"S": "guard"}}
    ddb.put_item(TableName=table, Item={**guard, "open": {"BOOL": True}})

    role = ctx.unique_name("sim2real-rvnone-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=INLINE_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:ConditionCheckItem", "dynamodb:PutItem", "dynamodb:GetItem"],
            "Resource": table_arn,
            "Condition": {"StringEqualsIfExists": {"dynamodb:ReturnValues": "NONE"}},
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=INLINE_POLICY), "NoSuchEntity"))

    sts = ctx.client("sts")
    grant = _past_iam_lag(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="rv-none"), "AssumeRole",
        lambda code, msg: code == "AccessDenied" and "not authorized to perform: sts:AssumeRole" in msg)
    k = grant["Credentials"]
    limited = ctx.client("dynamodb", creds={
        "aws_access_key_id": k["AccessKeyId"],
        "aws_secret_access_key": k["SecretAccessKey"],
        "aws_session_token": k["SessionToken"],
    })

    quiet = {"acct": {"S": "committed-with-none"}}
    _past_iam_lag(
        lambda: limited.transact_write_items(TransactItems=_txn(table, guard, quiet, "NONE")),
        "the transaction asking for NONE on condition failure",
        lambda code, msg: (code, msg) == _UNKNOWN_SESSION or (code == "AccessDeniedException" and any(
            msg.endswith(_NOT_ALLOWED.format(action)) for action in ("ConditionCheckItem", "PutItem"))),
    )
    seen = ddb.get_item(TableName=table, Key=quiet, ConsistentRead=True).get("Item")
    assert seen == quiet, f"the NONE transaction must commit its Put {quiet!r}; read back {seen!r}"

    loud = {"acct": {"S": "blocked-with-all-old"}}
    code, message = _refused_with(
        lambda: limited.transact_write_items(TransactItems=_txn(table, guard, loud, "ALL_OLD")))
    clause = " is not authorized to perform: dynamodb:ConditionCheckItem on resource: "
    reason = _NOT_ALLOWED.format("ConditionCheckItem")
    assert code == "AccessDeniedException", (
        f"ALL_OLD on the ConditionCheck falls outside ReturnValues=NONE; expected "
        f"AccessDeniedException, got {code!r}"
    )
    assert message.startswith("User: ") and message.endswith(reason) and clause in message, (
        f"the ConditionCheckItem denial must read 'User: <principal>{clause}<table>{reason}'; "
        f"got {message!r}"
    )
    left = ddb.get_item(TableName=table, Key=loud, ConsistentRead=True)
    assert "Item" not in left, (
        f"the denied transaction's Put must not be applied; read back {left.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
