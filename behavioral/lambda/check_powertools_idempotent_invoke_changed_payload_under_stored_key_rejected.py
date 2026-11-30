"""powertools-idempotent-invoke-changed-payload-under-stored-key-rejected."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import time
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "powertools-idempotent-invoke-changed-payload-under-stored-key-rejected"
GROUP = "idempotency"
SERVICES = ["lambda"]


_HANDLER = '''
import os
import uuid

from aws_lambda_powertools.utilities.idempotency import (
    DynamoDBPersistenceLayer,
    IdempotencyConfig,
    idempotent,
)

_store = DynamoDBPersistenceLayer(table_name=os.environ["LEDGER_TABLE"])
_config = IdempotencyConfig(event_key_jmespath="order_id", payload_validation_jmespath="amount")


@idempotent(config=_config, persistence_store=_store)
def handler(event, context):
    return {"order_id": event["order_id"], "amount": event["amount"], "run": str(uuid.uuid4())}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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


def _package() -> bytes:
    """A zip of the handler plus the runner's own copies of the library and its one dependency."""
    import aws_lambda_powertools
    import typing_extensions

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
        for module in (aws_lambda_powertools, typing_extensions):
            if os.path.basename(module.__file__) != "__init__.py":
                zf.write(module.__file__, os.path.basename(module.__file__))
                continue
            package = os.path.dirname(module.__file__)
            for root, dirs, files in os.walk(package):
                dirs[:] = [d for d in dirs if d != "__pycache__"]
                for name in files:
                    path = os.path.join(root, name)
                    zf.write(path, os.path.relpath(path, os.path.dirname(package)))
    return buf.getvalue()


def _create_function(lam, name, role_arn, code, table):
    """Create the function, retrying only while the new role cannot yet be assumed."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": code}, Timeout=20, MemorySize=256, Architectures=["x86_64"],
                Environment={"Variables": {"LEDGER_TABLE": table}},
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role never became assumable by Lambda")


def _invoke(lam, name, event) -> tuple:
    """``(FunctionError or None, parsed payload)`` of a synchronous invocation."""
    out = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
    return out.get("FunctionError"), json.loads(out["Payload"].read())


def _first_invoke(lam, name, event) -> tuple:
    """The first invocation, retried only while the role's new table grant is still propagating."""
    for attempt in range(10):
        err, body = _invoke(lam, name, event)
        denied = (err and body.get("errorType") == "IdempotencyPersistenceLayerError"
                  and "AccessDeniedException" in body.get("errorMessage", ""))
        if not denied:
            return err, body
        time.sleep(min(2 ** attempt, 15))
    return err, body


def _record_key(name: str, order_id: str) -> str:
    digest = hashlib.md5(json.dumps(order_id, sort_keys=True).encode()).hexdigest()
    return f"{name}.index.handler#{digest}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An idempotent handler replays the stored result for a repeated key, and a changed validated
    field under that key is refused while the stored record and its result stay as first written.

    Reference: https://docs.aws.amazon.com/powertools/python/latest/utilities/idempotency/
    """
    missing = [m for m in ("aws_lambda_powertools", "typing_extensions")
               if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    ddb = ctx.client("dynamodb")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-idem-role-")
    table = ctx.unique_name("sim2real-idem-ledger-")
    fn = ctx.unique_name("sim2real-idem-fn-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem",
                        "dynamodb:DeleteItem"],
             "Resource": f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}"},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
            {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="ledger", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="ledger"),
                             "NoSuchEntity"))

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _drop_table():
        ddb.delete_table(TableName=table)
        ddb.get_waiter("table_not_exists").wait(
            TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(_teardown(_drop_table, "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn, _package(), table)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    first_event = {"order_id": "ord-1", "amount": 10}
    err, first = _first_invoke(lam, fn, first_event)
    assert err is None, f"the first invocation failed: {err!r} {first!r}"
    assert first["order_id"] == "ord-1" and first["amount"] == 10, f"first result: {first!r}"

    err, repeat = _invoke(lam, fn, first_event)
    assert err is None, f"the repeated invocation failed: {err!r} {repeat!r}"
    assert repeat == first, f"a repeated key returned {repeat!r}, not the stored result {first!r}"

    err, other = _invoke(lam, fn, {"order_id": "ord-2", "amount": 10})
    assert err is None, f"a new key's invocation failed: {err!r} {other!r}"
    assert other["order_id"] == "ord-2" and other["run"] != first["run"], (
        f"a new key did not execute afresh: {other!r} against the stored {first!r}"
    )

    err, refused = _invoke(lam, fn, {"order_id": "ord-1", "amount": 99})
    assert err == "Unhandled", f"a changed amount under a stored key gave FunctionError {err!r}: {refused!r}"
    got = (refused.get("errorType"), refused.get("errorMessage"))
    assert got == ("IdempotencyValidationError",
                   "Payload does not match stored record for this event key"), (
        f"the refusal was {got!r}"
    )

    items = {}
    for page in ddb.get_paginator("scan").paginate(TableName=table, ConsistentRead=True):
        for item in page["Items"]:
            items[item["id"]["S"]] = item
    expected_keys = {_record_key(fn, "ord-1"), _record_key(fn, "ord-2")}
    assert set(items) == expected_keys, (
        f"the ledger holds {len(items)} record(s) whose keys match the expected two: "
        f"{sorted(k in expected_keys for k in items)!r}"
    )
    stored = items[_record_key(fn, "ord-1")]
    assert stored["status"]["S"] == "COMPLETED", f"the record status is {stored['status']!r}"
    assert json.loads(stored["data"]["S"]) == first, (
        f"the stored result changed to {stored['data']['S']!r} after the refused call"
    )
    assert stored["validation"]["S"] == hashlib.md5(b"10").hexdigest(), (
        f"the stored validation hash {stored['validation']['S']!r} is not that of amount 10"
    )

    err, again = _invoke(lam, fn, first_event)
    assert err is None and again == first, (
        f"the original payload after the refusal returned {err!r} {again!r}, not {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
