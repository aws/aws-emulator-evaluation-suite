"""enclosing-operation-deny-blocks-transact-put-but-not-plain-put-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "enclosing-operation-deny-blocks-transact-put-but-not-plain-put-rejected"
GROUP = "iam-conditions"
SERVICES = ["dynamodb"]

_BAD_TOKEN = ("UnrecognizedClientException", "The security token included in the request is invalid.")
_EXPLICIT_DENY = " with an explicit deny in an identity-based policy"
_NO_ALLOW = " because no identity-based policy allows the dynamodb:PutItem action"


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    answer = {k: v for k, v in answer.items() if k != "ResponseMetadata"}
    raise AssertionError(f"the call was expected to be denied but succeeded: {answer!r}")


def _once_propagated(fn, what: str, lagging, attempts: int = 10):
    """Call ``fn`` while ``lagging(code, message)`` says the refusal is the one a fresh role or
    policy gives before IAM has propagated it, backing off; bounded at ``attempts``."""
    delay = 1.0
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except ClientError as exc:
            pair = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message") or "")
            if not lagging(*pair) or attempt == attempts:
                raise AssertionError(f"{what} failed with {pair!r}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} never ran")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Deny conditioned on dynamodb:EnclosingOperation refuses a Put inside TransactWriteItems,
    writing nothing, and a Get inside TransactGetItems; the same principal's plain PutItem and
    GetItem are allowed.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html
    """
    ddb = ctx.client("dynamodb")
    iam = ctx.client("iam")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller_arn.split(":")[1]

    table = ctx.unique_name("sim2real-encop-deny-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "sku", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "sku", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]

    role = ctx.unique_name("sim2real-encop-deny-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [
        {
            "Effect": "Deny",
            "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:ConditionCheckItem"],
            "Resource": table_arn,
            "Condition": {"ForAnyValue:StringEquals": {
                "dynamodb:EnclosingOperation": ["TransactWriteItems", "TransactGetItems"],
            }},
        },
        {"Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem"],
         "Resource": table_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="no-transactions",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="no-transactions"), "NoSuchEntity"))

    sts = ctx.client("sts")
    session = _once_propagated(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="encop-deny"),
        "assuming the new role",
        lambda code, msg: code == "AccessDenied" and "not authorized to perform: sts:AssumeRole" in msg,
    )
    keys = session["Credentials"]
    as_role = ctx.client("dynamodb", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    plain = {"sku": {"S": "plain-put"}, "qty": {"N": "3"}}
    _once_propagated(
        lambda: as_role.put_item(TableName=table, Item=plain), "a plain PutItem under the role's Allow",
        lambda code, msg: (code, msg) == _BAD_TOKEN
        or (code == "AccessDeniedException" and msg.endswith(_NO_ALLOW)),
    )
    landed = ddb.get_item(TableName=table, Key={"sku": plain["sku"]}, ConsistentRead=True).get("Item")
    assert landed == plain, f"the allowed plain PutItem must store {plain!r}; read back {landed!r}"

    txn_item = {"sku": {"S": "txn-put"}, "qty": {"N": "5"}}
    refused = _refusal(lambda: as_role.transact_write_items(
        TransactItems=[{"Put": {"TableName": table, "Item": txn_item}}]))
    code, message = refused
    put_clause = " is not authorized to perform: dynamodb:PutItem on resource: "
    assert code == "AccessDeniedException", (
        f"a Put enclosed in TransactWriteItems must hit the conditioned Deny; got {refused!r}"
    )
    assert (message.startswith("User: ") and message.endswith(_EXPLICIT_DENY)
            and put_clause in message), (
        f"the transactional Put denial must read 'User: <principal>{put_clause}<table>"
        f"{_EXPLICIT_DENY}'; got {message!r}"
    )

    absent = ddb.get_item(TableName=table, Key={"sku": txn_item["sku"]}, ConsistentRead=True)
    assert "Item" not in absent, (
        f"the denied transactional Put must write nothing; read back {absent.get('Item')!r}"
    )
    read_refused = _refusal(lambda: as_role.transact_get_items(
        TransactItems=[{"Get": {"TableName": table, "Key": {"sku": plain["sku"]}}}]))
    code, message = read_refused
    get_clause = " is not authorized to perform: dynamodb:GetItem on resource: "
    assert code == "AccessDeniedException", (
        f"a Get enclosed in TransactGetItems must hit the conditioned Deny; got {read_refused!r}"
    )
    assert (message.startswith("User: ") and message.endswith(_EXPLICIT_DENY)
            and get_clause in message), (
        f"the transactional Get denial must read 'User: <principal>{get_clause}<table>"
        f"{_EXPLICIT_DENY}'; got {message!r}"
    )
    again = as_role.get_item(TableName=table, Key={"sku": plain["sku"]}, ConsistentRead=True)
    assert again.get("Item") == plain, (
        f"a plain GetItem by the same role must stay allowed and return {plain!r}; got "
        f"{again.get('Item')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
