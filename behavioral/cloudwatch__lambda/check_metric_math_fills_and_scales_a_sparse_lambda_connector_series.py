"""metric-math-fills-and-scales-a-sparse-lambda-connector-series."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-math-fills-and-scales-a-sparse-lambda-connector-series"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 5
_HOLE = 2

# The connector answers on the requested grid but leaves out the slot named by its second
# argument; each other slot carries base + slot index, base being its first argument.
_SOURCE = '''
def handler(event, context):
    if event.get("EventType") != "GetMetricData":
        return {"Error": {"Code": "Validation", "Value": "GetMetricData only"}}
    ask = event["GetMetricDataRequest"]
    first, last, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    base, hole = float(ask["Arguments"][0]), int(ask["Arguments"][1])
    slots = [n for n in range(len(range(first, last, step))) if n != hole]
    return {"MetricDataResults": [{
        "StatusCode": "Complete",
        "Label": "sparse",
        "Timestamps": [first + n * step for n in slots],
        "Values": [base + n for n in slots],
    }]}
'''


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` reads in a row find it absent."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _bundle():
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("source.py", _SOURCE)
    return raw.getvalue()


def _by_id(results):
    """Each query's series keyed by its Id: (status, [(epoch, value)])."""
    out = {}
    for r in results:
        points = list(zip((int(t.timestamp()) for t in r.get("Timestamps", [])),
                          r.get("Values", [])))
        out[r["Id"]] = (r.get("StatusCode"), sorted(points))
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Metric math applies to a LAMBDA() series like any other: FILL puts its value into the slot
    the connector left out, and arithmetic scales only the points the connector returned.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/using-metric-math.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")

    role = ctx.unique_name("sim2real-xsvc-cwfill-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-cwfill-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="source.handler", Code={"ZipFile": _bundle()},
                Timeout=8, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda; nothing else is retried.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    sid = "cw-datasource"
    lam.add_permission(FunctionName=fn, StatementId=sid, Action="lambda:InvokeFunction",
                       Principal="lambda.datasource.cloudwatch.amazonaws.com",
                       SourceAccount=ctx.account)
    ctx.on_cleanup(_teardown(lambda: lam.remove_permission(FunctionName=fn, StatementId=sid),
                             "ResourceNotFoundException"))

    top = int(time.time()) // _STEP * _STEP - 2 * _STEP
    first_s = top - _SLOTS * _STEP
    grid = [first_s + n * _STEP for n in range(_SLOTS)]
    base, fill_with = 40.0, -5.0
    queries = [
        {"Id": "src", "Expression": f'LAMBDA("{fn}", {base}, {_HOLE})', "Period": _STEP,
         "ReturnData": True},
        {"Id": "filled", "Expression": f"FILL(src, {fill_with})", "ReturnData": True},
        {"Id": "tripled", "Expression": "src * 3", "ReturnData": True},
    ]
    sparse = [(t, base + n) for n, t in enumerate(grid) if n != _HOLE]
    want = {
        "src": ("Complete", sparse),
        "filled": ("Complete", sorted(sparse + [(grid[_HOLE], fill_with)])),
        "tripled": ("Complete", [(t, 3 * v) for t, v in sparse]),
    }

    got = None
    # The new resource-policy statement takes a moment to reach CloudWatch.
    for attempt in range(8):
        got = _by_id(cw.get_metric_data(
            MetricDataQueries=queries, StartTime=datetime.fromtimestamp(first_s, timezone.utc),
            EndTime=datetime.fromtimestamp(top, timezone.utc), ScanBy="TimestampAscending",
        )["MetricDataResults"])
        if got.get("src", (None,))[0] == "Complete":
            break
        time.sleep(min(2 ** attempt, 8))
    assert sorted(got) == ["filled", "src", "tripled"], f"query ids returned: {sorted(got)!r}"
    assert got["src"] == want["src"], f"connector series: expected {want['src']!r}, got {got['src']!r}"
    assert got["filled"] == want["filled"], (
        f"FILL over the connector series: expected {want['filled']!r}, got {got['filled']!r}"
    )
    assert got["tripled"] == want["tripled"], (
        f"src * 3 over the connector series: expected {want['tripled']!r}, got {got['tripled']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
