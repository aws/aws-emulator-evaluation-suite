"""durable-history-small-pages-stitch-to-the-whole-history."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-history-small-pages-stitch-to-the-whole-history"
GROUP = "pagination"
SERVICES = ["lambda"]

_STEPS = 5
_PAGE = 2

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def square(step_context, k):
    return k * k


@durable_execution
def handler(event, context: DurableContext):
    total = 0
    for k in range(int(event["steps"])):
        total += context.step(square(k))
    return {"total": total}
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
    "AWSLambdaBasicExecutionRole",
    "AWSLambdaBasicDurableExecutionRolePolicy",
)
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


_INLINE_DOCUMENTS = {
    "AWSLambdaBasicDurableExecutionRolePolicy": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "lambda:CheckpointDurableExecution",
                    "lambda:GetDurableExecutionState"
                ],
                "Resource": "*"
            }
        ]
    }
}


_MANAGED_POLICY_ARNS = {"AWSLambdaBasicExecutionRole": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}

def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")

def _grant_policy(iam, ctx, role: str, name: str) -> None:
    """Attach ``name`` by ARN when it is a common AWS-managed service-role policy, else put it inline."""
    if name in _MANAGED_POLICY_ARNS:
        iam.attach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=_inline_document(ctx, name))


def _revoke_policy(iam, ctx, role: str, name: str) -> None:
    """Undo ``_grant_policy``: detach the managed policy or delete the inline one."""
    if name in _MANAGED_POLICY_ARNS:
        iam.detach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.delete_role_policy(RoleName=role, PolicyName=name)



def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent; a late flush recreates it."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dhp-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"))
    return arn


def _make_function(ctx, lam, role_arn: str) -> str:
    """A durable function; creation retries while the new role is not yet assumable."""
    name = ctx.unique_name("sim2real-dhp-fn-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return name
        assert cfg["State"] != "Failed", f"function went to Failed: {cfg.get('StateReasonCode')!r}"
        assert time.monotonic() < deadline, f"function still {cfg['State']!r} after 120s"
        time.sleep(2)


def _start(lam, fn: str, execution: str) -> str:
    resp = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"steps": _STEPS}).encode(), DurableExecutionName=execution,
    )
    assert resp["StatusCode"] == 202, f"asynchronous invoke answered {resp['StatusCode']!r}"
    if resp.get("DurableExecutionArn"):
        return resp["DurableExecutionArn"]
    deadline = time.monotonic() + 60
    while True:
        found = lam.list_durable_executions_by_function(
            FunctionName=fn, DurableExecutionName=execution)["DurableExecutions"]
        if found:
            return found[0]["DurableExecutionArn"]
        assert time.monotonic() < deadline, f"execution {execution!r} never listed in 60s"
        time.sleep(2)


def _settle(lam, arn: str, budget_s: float) -> dict:
    """The execution once it is terminal and its history ends with the terminal event."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ex = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            ex = {"Status": None}
        if ex["Status"] in _TERMINAL:
            last = lam.get_durable_execution_history(
                DurableExecutionArn=arn, ReverseOrder=True, MaxItems=1)["Events"]
            if last and last[0].get("ExecutionSucceededDetails") is not None:
                return ex
            if ex["Status"] != "SUCCEEDED":
                return ex
        assert time.monotonic() < deadline, f"execution not settled in {budget_s}s: {ex['Status']!r}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """Paging a durable execution's history two events at a time, following each NextMarker, yields
    the one-page history exactly: no event repeated or lost, and only the last page has no marker.
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam, _make_role(ctx))
    arn = _start(lam, fn, ctx.unique_name("sim2real-dhp-run-"))

    ex = _settle(lam, arn, min(240.0, _wait_budget(ctx, 90)))
    assert ex["Status"] == "SUCCEEDED", f"execution ended {ex['Status']!r}: {ex.get('Error')!r}"
    want_total = sum(k * k for k in range(_STEPS))
    assert json.loads(ex["Result"]) == {"total": want_total}, (
        f"execution result {ex.get('Result')!r}, expected total {want_total}")

    whole = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=1000)
    assert "NextMarker" not in whole, (
        f"a {len(whole['Events'])}-event history returned a NextMarker at MaxItems=1000")
    full_ids = [e["EventId"] for e in whole["Events"]]
    steps_done = [e for e in whole["Events"] if e.get("StepSucceededDetails") is not None]
    assert len(steps_done) == _STEPS, (
        f"history holds {len(steps_done)} succeeded steps, expected {_STEPS}")
    assert len(full_ids) == len(set(full_ids)), f"one-page history repeats an EventId: {full_ids!r}"

    pages: list[list] = []
    markers: list = []
    kwargs = {"DurableExecutionArn": arn, "MaxItems": _PAGE}
    for _ in range(len(full_ids) + 2):
        page = lam.get_durable_execution_history(**kwargs)
        pages.append(page["Events"])
        markers.append(page.get("NextMarker"))
        if not page.get("NextMarker"):
            break
        kwargs["Marker"] = page["NextMarker"]
    else:
        raise AssertionError(f"still paging after {len(pages)} pages of a {len(full_ids)}-event history")

    sizes = [len(p) for p in pages]
    assert all(s <= _PAGE for s in sizes), f"a page exceeded MaxItems={_PAGE}: sizes {sizes!r}"
    assert len(pages) >= 2 and all(sizes[:-1]), f"page sizes {sizes!r}, expected several non-empty"
    assert all(markers[:-1]) and markers[-1] is None, (
        f"marker presence per page {[m is not None for m in markers]!r}, expected all but the last")
    stitched = [e["EventId"] for p in pages for e in p]
    assert stitched == full_ids, (
        f"pages stitched to EventIds {stitched!r}, the one-page history is {full_ids!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
