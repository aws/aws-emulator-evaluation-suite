"""durable-parallel-results-keep-branch-order-when-the-first-branch-finishes-last."""
from __future__ import annotations

import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-parallel-results-keep-branch-order-when-the-first-branch-finishes-last"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, ParallelBranch, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    order = event["order"]

    def late(ctx):
        ctx.wait(Duration.from_seconds(event["hold"]), name="hold-late")
        return ctx.step(lambda _: f"late:{order}", name="stamp-late")

    def middle(ctx):
        return ctx.step(lambda _: f"middle:{order}", name="stamp-middle")

    def early(ctx):
        return ctx.step(lambda _: f"early:{order}", name="stamp-early")

    batch = context.parallel(
        [ParallelBranch(func=late, name="late-leg"), middle,
         ParallelBranch(func=early, name="early-leg")],
        name="three-legs",
    )
    return {"results": batch.get_results(),
            "reason": str(getattr(batch.completion_reason, "value", batch.completion_reason))}
'''


def _bundle(source: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_for(read, ready, *, budget_s: float, pause_s: float = 2.0):
    """Read until ``ready`` holds on the value; raise quoting the last read past the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _execution_role(ctx: Any, name: str) -> str:
    """A role Lambda assumes that may only checkpoint and read state of this check's function."""
    iam = ctx.client("iam")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = role["Arn"].split(":")[1]
    allowed = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{name}*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="checkpoint-only",
                        PolicyDocument=json.dumps(allowed))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="checkpoint-only"),
        "NoSuchEntity"))
    return role["Arn"]


def _durable_function(ctx: Any, lam, name: str, role_arn: str) -> None:
    """Create the durable function, retrying only while its new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _bundle(_SOURCE)}, Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in error["Message"] or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    config = _wait_for(lambda: lam.get_function_configuration(FunctionName=name),
                       lambda c: c["State"] in ("Active", "Failed"), budget_s=120.0)
    assert config["State"] == "Active", (
        f"function ended {config['State']!r}: {config.get('StateReason')!r}")


def _executions(lam, name: str) -> list[dict]:
    found, marker = [], None
    while True:
        args = {"FunctionName": name, "Qualifier": "$LATEST"}
        if marker:
            args["Marker"] = marker
        page = lam.list_durable_executions_by_function(**args)
        found.extend(page.get("DurableExecutions", []))
        marker = page.get("NextMarker")
        if not marker:
            return found


def _finish_executions(lam, name: str) -> None:
    """Stop what still runs and wait for every execution to end, so the delete finds none open."""
    try:
        open_runs = [x for x in _executions(lam, name) if x["Status"] == "RUNNING"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for run in open_runs:
        lam.stop_durable_execution(DurableExecutionArn=run["DurableExecutionArn"])
    _wait_for(lambda: _executions(lam, name),
              lambda xs: all(x["Status"] != "RUNNING" for x in xs), budget_s=60.0)


def _events(lam, arn: str) -> list[dict]:
    found, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            args["Marker"] = marker
        page = lam.get_durable_execution_history(**args)
        found.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx: Any) -> None:
    """A durable parallel returns its branches' results in the order the branches were given,
    even when the first branch waits and finishes last, and history names each branch.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-dparord-")
    role_arn = _execution_role(ctx, name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _durable_function(ctx, lam, name, role_arn)
    ctx.on_cleanup(lambda: _finish_executions(lam, name))

    order = ctx.unique_name("order-")
    answer = lam.invoke(
        FunctionName=name, Qualifier="$LATEST", DurableExecutionName=ctx.unique_name("legs-"),
        Payload=json.dumps({"order": order, "hold": 3}).encode(),
    )
    body = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"the parallel run failed: {body!r}"
    assert body == {"results": [f"late:{order}", f"middle:{order}", f"early:{order}"],
                    "reason": "ALL_COMPLETED"}, f"the parallel run returned {body!r}"

    arn = answer["DurableExecutionArn"]
    detail = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                       lambda d: d["Status"] != "RUNNING", budget_s=120.0)
    assert detail["Status"] == "SUCCEEDED", f"the execution ended {detail['Status']!r}"
    assert json.loads(detail["Result"]) == body, (
        f"the recorded result {detail.get('Result')!r} differs from the invoke's {body!r}")

    events = _events(lam, arn)
    branches = {}
    for e in events:
        if e.get("SubType") in ("Parallel", "ParallelBranch"):
            branches.setdefault((e["SubType"], e["Name"]), []).append(e["EventType"])
    expected = {("Parallel", "three-legs"): ["ContextStarted", "ContextSucceeded"]}
    for leg in ("late-leg", "parallel-branch-1", "early-leg"):
        expected[("ParallelBranch", leg)] = ["ContextStarted", "ContextSucceeded"]
    assert branches == expected, f"parallel contexts in history were {branches!r}"
    finished = [e["Name"] for e in events
                if e["EventType"] == "ContextSucceeded" and e.get("SubType") == "ParallelBranch"]
    assert finished[-1] == "late-leg", f"branches finished in the order {finished!r}"
    waits = [(e["EventType"], e["Name"]) for e in events if e["EventType"].startswith("Wait")]
    assert waits == [("WaitStarted", "hold-late"), ("WaitSucceeded", "hold-late")], (
        f"wait events in history were {waits!r}")
    assert events[-1]["EventType"] == "ExecutionSucceeded", (
        f"the history ended with {events[-1]['EventType']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
