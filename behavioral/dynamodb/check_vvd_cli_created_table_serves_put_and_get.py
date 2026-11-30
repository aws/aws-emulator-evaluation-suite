"""vvd-cli-created-table-serves-put-and-get."""

from __future__ import annotations

import json
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "vvd-cli-created-table-serves-put-and-get"
GROUP = "table-substrate"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A table the CLI's shorthand syntax created serves PutItem and a consistent GetItem on its
    composite key: CreateTable's front end does not change what the service stores or returns.
    """
    require_tools("aws")
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-clit-")
    out = json.loads(_cli(ctx, [
        "dynamodb", "create-table", "--table-name", name,
        "--attribute-definitions", "AttributeName=PK,AttributeType=S", "AttributeName=SK,AttributeType=S",
        "--key-schema", "AttributeName=PK,KeyType=HASH", "AttributeName=SK,KeyType=RANGE",
        "--billing-mode", "PAY_PER_REQUEST",
        "--tags", "Key=sim2real,Value=" + CHECK, "--output", "json"]))
    assert out["TableDescription"]["TableName"] == name, f"the CLI answered {out!r}"
    ctx.on_cleanup(lambda: _drop(ddb, name))
    _cli(ctx, ["dynamodb", "wait", "table-exists", "--table-name", name])

    ddb.put_item(TableName=name,
                 Item={"PK": {"S": "APP#1"}, "SK": {"S": "META"}, "v": {"S": "first"}})
    got = ddb.get_item(TableName=name, Key={"PK": {"S": "APP#1"}, "SK": {"S": "META"}},
                       ConsistentRead=True)["Item"]
    assert got["v"]["S"] == "first", f"a consistent read after a put on the CLI-built table returned {got!r}"

    n = ddb.query(TableName=name, ConsistentRead=True, KeyConditionExpression="PK = :p",
                 ExpressionAttributeValues={":p": {"S": "APP#1"}})["Count"]
    assert n == 1, f"a query on the CLI-built table's partition key found {n} item(s)"

    _drop(ddb, name)
    ddb.get_waiter("table_not_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    gone = _error(lambda: ddb.get_item(
        TableName=name, Key={"PK": {"S": "APP#1"}, "SK": {"S": "META"}}, ConsistentRead=True))
    assert gone == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a GetItem on the deleted CLI-built table raised {gone!r}")
    put_err = _error(lambda: ddb.put_item(
        TableName=name, Item={"PK": {"S": "APP#1"}, "SK": {"S": "META"}, "v": {"S": "second"}}))
    assert put_err == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a PutItem on the deleted CLI-built table raised {put_err!r}")


# ===== helpers =====
def _error(fn):
    """Call fn(); return the ClientError's (code, message) it raises. An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected a rejection, but the call SUCCEEDED and returned {result!r}")


def _drop(ddb, name: str) -> None:
    """Delete a table, retrying while it is still CREATING; raises on anything else."""
    for _ in range(40):
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(3)
    raise AssertionError(f"table {name} was still not deletable after 120s of retries")


def _cli(ctx, args: list[str]) -> str:
    """Run the aws CLI against the target and return stripped stdout (env=ctx.subprocess_env())."""
    proc = subprocess.run(["aws", *args], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=300)
    assert proc.returncode == 0, f"aws {' '.join(args)} exited {proc.returncode}: {proc.stderr[-400:]}"
    return proc.stdout.strip()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
