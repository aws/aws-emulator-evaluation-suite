"""get-metric-data-lambda-source-past-time-limit-reports-internal-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-lambda-source-past-time-limit-reports-internal-error"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch"]

_STEP = 60
_POINTS = 4
# CloudWatch waits at most 10 s for a connector answering a dashboard-style query; the lagging
# mode answers well after that, still inside the function's own timeout.
_LAG_S = 14
_FUNCTION_TIMEOUT_S = 25

_SOURCE = f'''
import time


def handler(event, context):
    request = event["GetMetricDataRequest"]
    mode, marker, offset = request["Arguments"]
    if mode == "throw":
        raise RuntimeError("connector " + marker + " has no backend")
    if mode == "lag":
        time.sleep({_LAG_S})
    first, last, step = int(request["StartTime"]), int(request["EndTime"]), int(request["Period"])
    stamps = list(range(first, last, step))
    return {{"MetricDataResults": [{{
        "StatusCode": "Complete",
        "Label": mode + "-" + marker,
        "Timestamps": stamps,
        "Values": [float(offset) * 2 + n for n in range(len(stamps))],
    }}]}}
'''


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
                    budget_s: float = 90.0) -> None:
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


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("source.py", _SOURCE)
    return out.getvalue()


def _deploy(lam, name: str, role_arn: str, tag_value: str) -> None:
    """Create the connector; a new role that Lambda cannot assume yet is retried, nothing else."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="source.handler",
                Code={"ZipFile": _package()},
                Timeout=_FUNCTION_TIMEOUT_S,
                MemorySize=128,
                Tags={"sim2real": tag_value, "cloudwatch:datasource": "custom"},
            )
            return
        except ClientError as exc:
            error = exc.response["Error"]
            role_not_ready = (
                error["Code"] == "InvalidParameterValueException" and "assume" in error["Message"]
            )
            if not role_not_ready or attempt == 9:
                raise
            time.sleep(min(3.0 * (attempt + 1), 12.0))  # IAM propagation has no readable state


def _until_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"connector state is {state!r}, expected 'Active'"
        if time.monotonic() > deadline:
            raise AssertionError(f"connector still {state!r} after {budget_s}s")
        time.sleep(2)


def _expression(fn: str, mode: str, marker: str, offset: int) -> str:
    return f'LAMBDA("{fn}", "{mode}", "{marker}", {offset})'


def _fetch(cw, queries: dict, start: datetime, end: datetime) -> dict:
    answer = cw.get_metric_data(
        MetricDataQueries=[
            {"Id": qid, "Expression": expr, "Period": _STEP} for qid, expr in queries.items()
        ],
        StartTime=start,
        EndTime=end,
    )
    return {r["Id"]: r for r in answer["MetricDataResults"]}


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Lambda data source that answers after CloudWatch's 10 s limit, or raises, yields an
    InternalError series with no data points, while a sibling query on the same function in the
    same GetMetricData request returns its full series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    fn = ctx.unique_name("sim2real-cwlag-")
    role = ctx.unique_name("sim2real-cwlag-role-")
    marker = ctx.unique_name("m")
    offset = int(time.time()) % 500 + 50

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{role}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for role {role!r}"
    )

    ctx.on_cleanup(lambda g=f"/aws/lambda/{fn}": _reap_log_group(logs, g))
    _deploy(lam, fn, role_arn, CHECK)
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    left = ctx.time_left()
    _until_active(lam, fn, 120.0 if left is None else min(120.0, left / 4))

    lam.add_permission(
        FunctionName=fn,
        StatementId="metrics-data-source",
        Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com",
        SourceAccount=ctx.account,
    )

    aligned = int(time.time()) // _STEP * _STEP
    first = aligned - 8 * _STEP
    start = datetime.fromtimestamp(first, tz=timezone.utc)
    end = datetime.fromtimestamp(first + _POINTS * _STEP, tz=timezone.utc)
    want = {first + n * _STEP: float(offset * 2 + n) for n in range(_POINTS)}

    # The invoke grant takes effect with nothing to read: re-send the prompt query alone
    # until it is no longer Forbidden, a bounded number of times.
    prompt = {"prompt": _expression(fn, "now", marker, offset)}
    seen: dict = {}
    for attempt in range(10):
        seen = _fetch(cw, prompt, start, end)
        if seen["prompt"]["StatusCode"] != "Forbidden":
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))

    results = _fetch(cw, {
        "prompt": _expression(fn, "now", marker, offset),
        "lagging": _expression(fn, "lag", marker, offset),
        "throwing": _expression(fn, "throw", marker, offset),
    }, start, end)
    assert sorted(results) == ["lagging", "prompt", "throwing"], (
        f"GetMetricData answered ids {sorted(results)!r}"
    )

    on_time = results["prompt"]
    assert on_time["StatusCode"] == "Complete", (
        f"prompt connector query reported {on_time['StatusCode']!r}: {on_time!r}"
    )
    got = {int(ts.timestamp()): v for ts, v in zip(on_time["Timestamps"], on_time["Values"])}
    assert got == want, f"prompt series held {sorted(got.items())!r}, expected {sorted(want.items())!r}"
    assert on_time["Label"] == f"now-{marker}", f"prompt series label was {on_time['Label']!r}"

    for qid, note in (
        ("lagging", "The integration with Lambda timed out"),
        ("throwing", "The Lambda function returned an error"),
    ):
        failed = results[qid]
        assert failed["StatusCode"] == "InternalError", (
            f"{qid} connector query reported {failed['StatusCode']!r}, expected "
            f"'InternalError': {failed!r}"
        )
        assert (failed["Timestamps"], failed["Values"]) == ([], []), (
            f"{qid} series kept {len(failed['Timestamps'])} timestamp(s) and "
            f"{len(failed['Values'])} value(s)"
        )
        messages = [(m["Code"], m["Value"]) for m in failed["Messages"]]
        assert messages == [("Lambda", note)], f"{qid} series messages were {messages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
