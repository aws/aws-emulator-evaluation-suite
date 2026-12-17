"""powertools-idempotent-key-still-in-progress-rejected."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import pathlib
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "powertools-idempotent-key-still-in-progress-rejected"
GROUP = "idempotency"
SERVICES = ["lambda"]

_SOURCE = '''
import os
import time
import uuid

import boto3
from aws_lambda_powertools.utilities.idempotency import (
    DynamoDBPersistenceLayer,
    IdempotencyConfig,
    idempotent,
)

_TABLE = os.environ["STORE_TABLE"]
_ddb = boto3.client("dynamodb")
_layer = DynamoDBPersistenceLayer(table_name=_TABLE)


def _released(ticket):
    key = {"id": {"S": "gate#" + ticket}}
    return "Item" in _ddb.get_item(TableName=_TABLE, Key=key, ConsistentRead=True)


@idempotent(config=IdempotencyConfig(event_key_jmespath="ticket"), persistence_store=_layer)
def handler(event, context):
    if event.get("wait_for_gate"):
        while not _released(event["ticket"]):
            if context.get_remaining_time_in_millis() < 5000:
                raise TimeoutError("gate item never written")
            time.sleep(1)
    return {"ticket": event["ticket"], "execution": uuid.uuid4().hex}
'''

_ASSUME = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                   "Principal": {"Service": "lambda.amazonaws.com"}}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _bundle() -> bytes:
    """The handler module beside the runner's installed library and its typing dependency."""
    import aws_lambda_powertools
    import typing_extensions

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", _SOURCE)
        single = pathlib.Path(typing_extensions.__file__)
        archive.write(single, single.name)
        pkg = pathlib.Path(aws_lambda_powertools.__file__).parent
        for path in sorted(pkg.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                archive.write(path, str(path.relative_to(pkg.parent)))
    return out.getvalue()


def _sync(lam, fn: str, event: dict) -> tuple:
    """``(FunctionError, decoded payload)`` of one RequestResponse invocation."""
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
    return resp.get("FunctionError"), json.loads(resp["Payload"].read())


def _stored(ddb, table: str, key: str):
    return ddb.get_item(TableName=table, Key={"id": {"S": key}}, ConsistentRead=True).get("Item")


def _await_status(ddb, table: str, key: str, status: str, budget_s: float) -> dict:
    """Poll the idempotency record until its status is ``status``; raise with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        item = _stored(ddb, table, key)
        if item and item["status"]["S"] == status:
            return item
        if time.monotonic() > deadline:
            seen = item["status"]["S"] if item else None
            raise AssertionError(f"the record for the held ticket has status {seen!r}, not {status!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An idempotent handler refuses a repeated key while its first execution is still running, and
    once that execution completes the same request returns its stored result instead of re-running.

    Reference: https://docs.aws.amazon.com/powertools/python/latest/utilities/idempotency/
    """
    absent = [m for m in ("aws_lambda_powertools", "typing_extensions")
              if importlib.util.find_spec(m) is None]
    if absent:
        raise RequiredToolMissing(absent, "module")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    logs = ctx.client("logs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    role = ctx.unique_name("sim2real-inprog-role-")
    table = ctx.unique_name("sim2real-inprog-store-")
    fn = ctx.unique_name("sim2real-inprog-fn-")

    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_ASSUME, Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                        "dynamodb:DeleteItem"],
             "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="store", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="store"),
                             "NoSuchEntity"))

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST", Tags=tag,
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
    )

    def _remove_table() -> None:
        ddb.delete_table(TableName=table)
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_teardown(_remove_table, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    package = _bundle()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": package}, Timeout=60, MemorySize=256, Tags={"sim2real": CHECK},
                Environment={"Variables": {"STORE_TABLE": table}},
            )
            break
        except ClientError as exc:
            # a role created moments ago is not yet assumable by Lambda
            if "assume" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.put_function_event_invoke_config(FunctionName=fn, MaximumRetryAttempts=0)

    held = {"ticket": "tk-held", "wait_for_gate": True}
    digest = hashlib.md5(json.dumps("tk-held", sort_keys=True).encode()).hexdigest()
    held_key = f"{fn}.index.handler#{digest}"

    accepted = lam.invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps(held).encode())
    assert accepted["StatusCode"] == 202, f"the queued invocation answered {accepted['StatusCode']!r}"
    _await_status(ddb, table, held_key, "INPROGRESS", 90.0)

    err, refused = _sync(lam, fn, held)
    assert err == "Unhandled", f"a repeat of the running key gave FunctionError {err!r}: {refused!r}"
    got = (refused.get("errorType"), refused.get("errorMessage"))
    assert got == ("IdempotencyAlreadyInProgressError",
                   f"Execution already in progress with idempotency key: ticket={held_key}"), (
        f"the refusal of the running key was {got!r}"
    )
    still = _stored(ddb, table, held_key)
    assert still is not None and still["status"]["S"] == "INPROGRESS" and "data" not in still, (
        f"the refused repeat changed the running record: {still!r}"
    )

    err, other = _sync(lam, fn, {"ticket": "tk-free"})
    assert err is None and other.get("ticket") == "tk-free", (
        f"a different key did not run while the held one was in progress: {err!r} {other!r}"
    )

    ddb.put_item(TableName=table, Item={"id": {"S": "gate#tk-held"}})
    done = _await_status(ddb, table, held_key, "COMPLETED", 75.0)
    first = json.loads(done["data"]["S"])
    assert first.get("ticket") == "tk-held", f"the completed record stores {first!r}"

    err, replay = _sync(lam, fn, held)
    assert err is None, f"the repeat after completion failed: {err!r} {replay!r}"
    assert replay == first, (
        f"the repeat after completion returned {replay!r}, not the stored result {first!r}"
    )
    assert other["execution"] != first["execution"], (
        f"two different keys share one execution id {first['execution']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
