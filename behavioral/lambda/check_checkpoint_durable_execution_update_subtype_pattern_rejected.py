"""checkpoint-durable-execution-update-subtype-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-update-subtype-pattern-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def add_one(step_context, n):
    return n + 1


@durable_execution
def handler(event, context: DurableContext):
    return {"total": context.step(add_one(event["n"]))}
'''
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
_DURABLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."
# base64 of a token the service never issued for this execution.
_FOREIGN_TOKEN = "bmV2ZXItaXNzdWVk"


def _teardown(undo, *not_found: str):
    """Cleanup for ``undo``; only the listed not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _WORKFLOW)
    return buf.getvalue()


def _rejection(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal but the call returned {out!r}")


def _history(lam, arn: str) -> list[tuple]:
    events: list[tuple] = []
    kwargs = {"DurableExecutionArn": arn}
    for _ in range(20):
        page = lam.get_durable_execution_history(**kwargs)
        events.extend((e.get("EventId"), e.get("EventType"), e.get("Id")) for e in page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]
    raise AssertionError("history paging did not end within 20 pages")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CheckpointDurableExecution refuses an operation update whose SubType breaks its
    [a-zA-Z0-9-_] pattern before it looks at the token; a conforming SubType reaches the token check.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ckpt-sub-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_DURABLE_POLICY)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_DURABLE_POLICY), "NoSuchEntity")
    )

    fn = ctx.unique_name("sim2real-ckpt-sub-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    request = {
        "FunctionName": fn,
        "Runtime": "python3.13",
        "Role": role_arn,
        "Handler": "flow.handler",
        "Code": {"ZipFile": _bundle()},
        "Timeout": 30,
        "Publish": True,
        "DurableConfig": {"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
        "Tags": {"sim2real": CHECK},
    }
    created = None
    for attempt in range(10):
        try:
            created = lam.create_function(**request)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _ROLE_PENDING:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert created is not None, "CreateFunction never returned"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, Qualifier=created["Version"], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    resp = lam.invoke(FunctionName=fn, Qualifier=created["Version"], Payload=json.dumps({"n": 41}).encode())
    payload = json.loads(resp["Payload"].read())
    assert payload == {"total": 42}, f"the durable invocation returned {payload!r}, expected {{'total': 42}}"
    arn = resp["DurableExecutionArn"]

    status = None
    for attempt in range(15):
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        if status == "SUCCEEDED":
            break
        time.sleep(min(2 ** attempt, 8))
    assert status == "SUCCEEDED", f"the durable execution ended {status!r}, expected 'SUCCEEDED'"
    before = _history(lam, arn)

    def checkpoint(sub_type: str):
        return lambda: lam.checkpoint_durable_execution(
            DurableExecutionArn=arn,
            CheckpointToken=_FOREIGN_TOKEN,
            Updates=[{"Id": "extra-op", "Type": "STEP", "Action": "START", "SubType": sub_type}],
        )

    bad = _rejection(checkpoint("Step.Extra"))
    want_bad = (
        "ValidationException",
        "1 validation error detected: Value 'Step.Extra' at 'updates.1.member.subType' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9-_]+",
    )
    assert bad == want_bad, f"a SubType with a '.' was answered {bad!r}, expected {want_bad!r}"

    near = _rejection(checkpoint("Step-Extra_1"))
    want_near = ("InvalidParameterValueException", "Invalid checkpoint token")
    assert near == want_near, f"a conforming SubType was answered {near!r}, expected {want_near!r}"

    after = _history(lam, arn)
    assert after == before, f"refused checkpoints changed the execution history: {before!r} -> {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
