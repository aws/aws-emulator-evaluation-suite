"""get-durable-execution-history-max-items-outside-range-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-durable-execution-history-max-items-outside-range-rejected"
GROUP = "durable-execution-history"
SERVICES = ["lambda"]

_SOURCE = """
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def add(step_context, a, b):
    return a + b


@durable_execution
def handler(event, context: DurableContext):
    total = 0
    for i in range(event["steps"]):
        total = context.step(add(total, i + 1), name=f"add-{i}")
    return {"total": total}
"""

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
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _package() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _gone_ok(undo, *absent_codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until ``reads`` reads in a row find it absent; raise when the budget ends."""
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


def _own_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dxhist-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_gone_ok(
            lambda p=policy: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_when_role_assumable(lam, **kwargs) -> dict:
    """CreateFunction, waiting out a just-created role that Lambda cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)  # IAM propagation exposes no condition to poll
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _until_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r}, not Active"
        assert time.monotonic() < deadline, "function still Pending after 120s"
        time.sleep(2)


def _terminal(lam, arn: str) -> dict:
    """GetDurableExecution once the execution is visible and finished."""
    deadline = time.monotonic() + 180
    while True:
        try:
            state = lam.get_durable_execution(DurableExecutionArn=arn)
            if state["Status"] in _TERMINAL:
                return state
        except ClientError as exc:
            # a just-started execution can be listed before it is readable
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        assert time.monotonic() < deadline, "durable execution not finished after 180s"
        time.sleep(3)


def _history(lam, arn: str, max_items: int) -> tuple[list[dict], int]:
    """Every event of ``arn`` read in pages of ``max_items``, and the number of pages."""
    events, marker, pages = [], None, 0
    while True:
        kwargs = {"DurableExecutionArn": arn, "MaxItems": max_items}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        pages += 1
        assert pages <= 60, "history paging did not end within 60 pages"
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events, pages


@tags("axis:rejection", "cap:c2", "cap:c3", "cap:c4", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDurableExecutionHistory refuses MaxItems 1001 and -1 on a finished execution; MaxItems
    0 and 1000 return its whole history in one page, and MaxItems 1 pages the same events one by one.
    """
    lam = ctx.client("lambda")
    # the SDK would refuse -1 itself; the service must be the one to answer it
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    logs = ctx.client("logs")
    role_arn = _own_role(ctx)
    fn = ctx.unique_name("sim2real-dxhist-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_when_role_assumable(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
        Code={"ZipFile": _package()}, Timeout=30, Tags={"sim2real": CHECK},
        DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
    )
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    _until_active(lam, fn)

    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"steps": 3}).encode(),
        DurableExecutionName=ctx.unique_name("hist-"),
    )
    arn = started["DurableExecutionArn"]
    final = _terminal(lam, arn)
    assert final["Status"] == "SUCCEEDED", f"the durable execution ended {final['Status']!r}"
    assert json.loads(final["Result"]) == {"total": 6}, f"execution result {final.get('Result')!r}"

    whole = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=1000)
    events = whole["Events"]
    assert "NextMarker" not in whole, "MaxItems 1000 left a NextMarker on a short history"
    ids = [e["EventId"] for e in events]
    assert len(ids) >= 5 and ids == sorted(set(ids)), f"history event ids {ids!r}"
    assert "ExecutionStartedDetails" in events[0], f"first event keys {sorted(events[0])!r}"
    assert "ExecutionSucceededDetails" in events[-1], f"last event keys {sorted(events[-1])!r}"

    default = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=0)
    assert [e["EventId"] for e in default["Events"]] == ids, (
        f"MaxItems 0 returned ids {[e['EventId'] for e in default['Events']]!r}, expected {ids!r}"
    )

    one_by_one, pages = _history(lam, arn, 1)
    assert [e["EventId"] for e in one_by_one] == ids, (
        f"paging by 1 returned ids {[e['EventId'] for e in one_by_one]!r}, expected {ids!r}"
    )
    assert pages == len(ids), f"paging by 1 took {pages} pages for {len(ids)} events"

    for value, bound in ((1001, "less than or equal to 1000"), (-1, "greater than or equal to 0")):
        got = _refusal(lambda v=value: raw.get_durable_execution_history(
            DurableExecutionArn=arn, MaxItems=v))
        want = (
            "ValidationException",
            f"1 validation error detected: Value '{value}' at 'maxItems' failed to satisfy "
            f"constraint: Member must have value {bound}",
        )
        assert got == want, f"MaxItems {value} was answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
