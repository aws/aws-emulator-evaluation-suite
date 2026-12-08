"""enclosing-operation-allow-admits-transactions-only-plain-put-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enclosing-operation-allow-admits-transactions-only-plain-put-rejected"
GROUP = "iam-conditions"
SERVICES = ["dynamodb"]

POLICY_NAME = "transactions-only"
_PUT_NOT_ALLOWED = " because no identity-based policy allows the dynamodb:PutItem action"
_STALE_TOKEN = ("UnrecognizedClientException",
                "The security token included in the request is invalid.")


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


def _denial(fn) -> tuple:
    """(code, message) the call is refused with; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    out = {k: v for k, v in out.items() if k != "ResponseMetadata"}
    raise AssertionError(f"expected an access denial, but the call returned {out!r}")


def _after_propagation(fn, label: str, pending, attempts: int = 10):
    """Retry ``fn`` with backoff while ``pending(code, message)`` holds, as it does for the refusal
    a fresh role or policy gives until IAM has propagated it; at most ``attempts`` calls."""
    pause = 1.0
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message") or "")
            if not pending(*got) or n == attempts - 1:
                raise AssertionError(f"{label}: {got!r}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{label}: no attempt was made")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An Allow on PutItem and GetItem conditioned on dynamodb:EnclosingOperation admits them inside
    TransactWriteItems and TransactGetItems only; the same principal's bare PutItem is denied.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    me = ctx.client("sts").get_caller_identity()["Arn"]
    partition = me.split(":")[1]

    table = ctx.unique_name("sim2real-encop-only-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "order_id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "order_id", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-encop-only-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=POLICY_NAME, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:ConditionCheckItem"],
            "Resource": table_arn,
            "Condition": {"ForAnyValue:StringEquals": {
                "dynamodb:EnclosingOperation": ["TransactWriteItems", "TransactGetItems"],
            }},
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=POLICY_NAME), "NoSuchEntity"))

    sts = ctx.client("sts")
    assumed = _after_propagation(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="encop-only"), "AssumeRole",
        lambda code, msg: code == "AccessDenied" and "not authorized to perform: sts:AssumeRole" in msg)
    c = assumed["Credentials"]
    scoped = ctx.client("dynamodb", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })

    in_txn = {"order_id": {"S": "inside-transaction"}, "total": {"N": "42"}}
    _after_propagation(
        lambda: scoped.transact_write_items(TransactItems=[{"Put": {"TableName": table,
                                                                     "Item": in_txn}}]),
        "TransactWriteItems Put under the transactions-only Allow",
        lambda code, msg: (code, msg) == _STALE_TOKEN
        or (code == "AccessDeniedException" and msg.endswith(_PUT_NOT_ALLOWED)),
    )
    got = scoped.transact_get_items(
        TransactItems=[{"Get": {"TableName": table, "Key": {"order_id": in_txn["order_id"]}}}]
    )["Responses"]
    assert [r.get("Item") for r in got] == [in_txn], (
        f"TransactGetItems by the same role must return the transactional write {in_txn!r}; "
        f"got {got!r}"
    )

    bare = {"order_id": {"S": "outside-transaction"}, "total": {"N": "7"}}
    code, message = _denial(lambda: scoped.put_item(TableName=table, Item=bare))
    clause = " is not authorized to perform: dynamodb:PutItem on resource: "
    assert code == "AccessDeniedException", (
        f"a bare PutItem has no enclosing transaction and must be AccessDeniedException; got {code!r}"
    )
    assert message.startswith("User: ") and message.endswith(_PUT_NOT_ALLOWED) and clause in message, (
        f"the bare PutItem denial must read 'User: <principal>{clause}<table>{_PUT_NOT_ALLOWED}'; "
        f"got {message!r}"
    )

    stored = ddb.get_item(TableName=table, Key={"order_id": bare["order_id"]}, ConsistentRead=True)
    assert "Item" not in stored, f"the denied bare PutItem stored {stored.get('Item')!r}"
    kept = ddb.get_item(TableName=table, Key={"order_id": in_txn["order_id"]}, ConsistentRead=True)
    assert kept.get("Item") == in_txn, (
        f"the transactional item must be unchanged after the denial; got {kept.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
