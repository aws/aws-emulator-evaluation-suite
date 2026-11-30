"""checkpoint-repeated-client-token-has-one-effect."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-repeated-client-token-has-one-effect"
GROUP = "idempotency"
SERVICES = ["lambda"]

# A handler that drives its own checkpoints with the token Lambda hands to the invocation.
_RAW_HANDLER = '''
import json
import uuid

import boto3
from botocore.exceptions import ClientError

client = boto3.client("lambda")


def _call(**kw):
    try:
        out = client.checkpoint_durable_execution(**kw)
    except ClientError as exc:
        return None, [exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")]
    return out, None


def _ops(out):
    return sorted([o["Id"], o.get("Status")] for o in out["NewExecutionState"].get("Operations", []))


def handler(event, context):
    arn = event["DurableExecutionArn"]
    opening = event["CheckpointToken"]
    repeat_token = uuid.uuid4().hex
    start = [{"Id": "idem-step-1", "Type": "STEP", "Action": "START", "Name": "charge card"}]
    first, first_err = _call(DurableExecutionArn=arn, CheckpointToken=opening,
                             ClientToken=repeat_token, Updates=start)
    second, second_err = _call(DurableExecutionArn=arn, CheckpointToken=opening,
                               ClientToken=repeat_token, Updates=start)
    other = [{"Id": "idem-step-2", "Type": "STEP", "Action": "START", "Name": "ship order"}]
    _, stale_err = _call(DurableExecutionArn=arn, CheckpointToken=opening,
                         ClientToken=uuid.uuid4().hex, Updates=other)
    summary = {"first_error": first_err, "second_error": second_err, "stale_error": stale_err}
    if first and second:
        summary["same_ops"] = _ops(first) == _ops(second)
        finish = [{"Id": "idem-step-1", "Type": "STEP", "Action": "SUCCEED",
                   "Payload": json.dumps("charged")}]
        _, summary["finish_error"] = _call(DurableExecutionArn=arn,
                                           CheckpointToken=second["CheckpointToken"],
                                           ClientToken=uuid.uuid4().hex, Updates=finish)
    return {"Status": "SUCCEEDED", "Result": json.dumps(summary)}
'''
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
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


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("driver.py", _RAW_HANDLER)
    return buf.getvalue()


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-ckidem-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create(lam, **kwargs) -> dict:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidParameterValueException"
                    and "cannot be assumed" in err.get("Message", "")) or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    raise AssertionError("unreachable")


def _terminal(lam, arn: str, budget_s: float = 150.0) -> dict:
    """GetDurableExecution once the execution leaves RUNNING; a fresh ARN may read not-found first."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if last["Status"] != "RUNNING":
                return last
        time.sleep(3)
    raise AssertionError(f"durable execution still not finished after {budget_s}s: {last!r}")


def _events(lam, arn: str) -> list:
    out, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        out.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return out


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A CheckpointDurableExecution repeated with the same ClientToken and parameters answers like
    the first and records the step once, while the spent token is refused for any other update.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _role(ctx)

    fn = ctx.unique_name("sim2real-behav-ckidem-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create(lam, FunctionName=fn, Runtime="python3.13", Handler="driver.handler", Role=role,
            Code={"ZipFile": _archive()}, Timeout=30,
            DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
            Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("ckidem-"), Payload=b"{}")
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    done = _terminal(lam, arn)
    assert done["Status"] == "SUCCEEDED", f"execution ended {done['Status']!r}: {done.get('Error')!r}"
    summary = json.loads(done["Result"])

    assert summary["first_error"] is None, f"first checkpoint refused: {summary['first_error']!r}"
    assert summary["second_error"] is None, (
        f"the identical repeat was refused instead of answered: {summary['second_error']!r}"
    )
    assert summary["stale_error"] == ["InvalidParameterValueException", "Invalid checkpoint token"], (
        f"the spent token with a new ClientToken was answered {summary['stale_error']!r}"
    )
    assert summary["finish_error"] is None, f"finishing the step failed: {summary['finish_error']!r}"

    history = _events(lam, arn)
    seen = sorted((e["EventType"], e.get("Id")) for e in history if e["EventType"].startswith("Step"))
    assert seen == [("StepStarted", "idem-step-1"), ("StepSucceeded", "idem-step-1")], (
        f"step events in the history: {seen!r}"
    )

    assert summary["same_ops"] is True, f"repeat answered differently: {summary!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
