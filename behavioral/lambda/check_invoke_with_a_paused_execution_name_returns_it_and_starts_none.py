"""invoke-with-a-paused-execution-name-returns-it-and-starts-none."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-with-a-paused-execution-name-returns-it-and-starts-none"
GROUP = "durable-execution-control"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


@durable_execution
def lambda_handler(event, context: DurableContext):
    def _hand_off(callback_id, step_context):
        return None

    verdict = context.wait_for_callback(
        _hand_off, name="approval",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    if isinstance(verdict, bytes):
        verdict = verdict.decode("utf-8")
    return {"ticket": event["ticket"], "verdict": verdict}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_OPEN = {"RUNNING"}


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _until(ctx, probe, done, what: str, budget_s: float = 180.0):
    """Read ``probe()`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 30.0, 5.0)))
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _durable_function(ctx) -> str:
    """A durable python3.13 function whose role may only checkpoint and read its own executions."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    fn = ctx.unique_name("sim2real-pause-")
    role = iam.create_role(RoleName=fn, AssumeRolePolicyDocument=_TRUST,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}:*",
    }]}
    iam.put_role_policy(RoleName=fn, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=fn, PolicyName="checkpoint"),
                             "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # fixed-wait: IAM exposes no signal that a new role policy is in force; the create retry below
    # covers the trust policy, this pause covers the checkpoint grant the first invocation uses.
    time.sleep(10)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role["Arn"], Handler="app.lambda_handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s in ("Active", "Failed"), f"function {fn} to leave Pending")
    state = lam.get_function_configuration(FunctionName=fn)["State"]
    assert state == "Active", f"function {fn} reached State={state!r}, expected 'Active'"
    return fn


def _start(ctx, fn: str, name: str, payload: dict) -> str:
    """Start a named execution and register a stop for it if it is still open at teardown."""
    lam = ctx.client("lambda")
    resp = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                      DurableExecutionName=name, Payload=json.dumps(payload).encode())
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke returned {resp['StatusCode']!r}"
    arn = resp.get("DurableExecutionArn")
    assert arn and f"/durable-execution/{name}/" in arn, (
        f"invoke response named execution ARN {arn!r}, expected one under the execution name {name!r}"
    )

    def stop_if_open(a=arn) -> None:
        if lam.get_durable_execution(DurableExecutionArn=a)["Status"] not in ("SUCCEEDED", "FAILED",
                                                                              "STOPPED", "TIMED_OUT"):
            lam.stop_durable_execution(DurableExecutionArn=a)

    ctx.on_cleanup(_teardown(stop_if_open, "ResourceNotFoundException"))
    return arn


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kw = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _history_once_visible(lam, arn: str) -> list:
    """The history, or no events while the just-started execution is not yet readable."""
    try:
        return _history(lam, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


def _first(events: list, kind: str) -> dict:
    found = [e for e in events if e["EventType"] == kind]
    assert found, f"no {kind} event in history; event types were {[e['EventType'] for e in events]!r}"
    return found[0]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoking with the name of a paused durable execution returns that execution and starts none:
    it stays PAUSED, and once resumed it finishes on the first invocation's input, not the second's.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    fn = _durable_function(ctx)
    name = ctx.unique_name("order-")
    arn = _start(ctx, fn, name, {"ticket": "first-input"})

    events = _until(ctx, lambda: _history_once_visible(lam, arn),
                    lambda evs: any(e["EventType"] == "CallbackStarted" for e in evs),
                    "the execution to open its callback")
    callback_id = _first(events, "CallbackStarted")["CallbackStartedDetails"]["CallbackId"]
    lam.pause_durable_execution(DurableExecutionArn=arn)
    paused = _until(ctx, lambda: lam.get_durable_execution(DurableExecutionArn=arn)["Status"],
                    lambda s: s not in _OPEN, "the pause to take effect")
    assert paused == "PAUSED", f"a waiting execution paused into {paused!r}"

    again = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                       DurableExecutionName=name, Payload=json.dumps({"ticket": "second-input"}).encode())
    assert again["StatusCode"] == 202, f"the repeated asynchronous invoke returned {again['StatusCode']!r}"
    assert again.get("DurableExecutionArn") == arn, (
        "the repeated name answered a different execution ARN than the paused one"
    )
    held = lam.get_durable_execution(DurableExecutionArn=arn)
    assert held["Status"] == "PAUSED", f"the repeated invoke moved the execution to {held['Status']!r}"
    assert json.loads(held["InputPayload"]) == {"ticket": "first-input"}, (
        f"the execution input became {held.get('InputPayload')!r}"
    )
    listed = _until(ctx, lambda: lam.list_durable_executions_by_function(
                        FunctionName=fn, DurableExecutionName=name)["DurableExecutions"],
                    lambda xs: any(x["DurableExecutionArn"] == arn for x in xs),
                    "the paused execution to be listed under its name")
    assert [x["DurableExecutionArn"] for x in listed] == [arn], (
        f"{len(listed)} executions are listed under the name, expected exactly the paused one"
    )
    starts = [e["EventType"] for e in _history(lam, arn) if e["EventType"] == "ExecutionStarted"]
    assert len(starts) == 1, f"history holds {len(starts)} ExecutionStarted events, expected 1"

    lam.resume_durable_execution(DurableExecutionArn=arn)
    lam.send_durable_execution_callback_success(CallbackId=callback_id, Result=b"shipped")
    done = _until(ctx, lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                  lambda d: d["Status"] not in ("RUNNING", "PAUSED", "PAUSING"),
                  "the resumed execution to finish")
    assert done["Status"] == "SUCCEEDED", f"the resumed execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"ticket": "first-input", "verdict": "shipped"}, (
        f"the resumed execution returned {done.get('Result')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
