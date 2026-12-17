"""lambda-connector-partial-series-keep-their-status-and-messages."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-connector-partial-series-keep-their-status-and-messages"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 60
_SLOTS = 3

# The connector returns two series for one query: a whole one, and one that reports PartialData
# with a message of its own; the argument names the message code.
_SOURCE = '''
def handler(event, context):
    if event.get("EventType") != "GetMetricData":
        return {"Error": {"Code": "Validation", "Value": "GetMetricData only"}}
    ask = event["GetMetricDataRequest"]
    first, last, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    stamps = list(range(first, last, step))
    note = str(ask["Arguments"][0])
    return {"MetricDataResults": [
        {"StatusCode": "Complete", "Label": "whole",
         "Timestamps": stamps, "Values": [10.0 * (n + 1) for n in range(len(stamps))]},
        {"StatusCode": "PartialData", "Label": "part",
         "Messages": [{"Code": note, "Value": "backend shard offline"}],
         "Timestamps": stamps[:1], "Values": [0.5]},
    ]}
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


def _flatten(results):
    """Every returned series as (Id, Label, StatusCode, epochs, values, sorted messages)."""
    return sorted(
        (r["Id"], r.get("Label"), r.get("StatusCode"),
         [int(t.timestamp()) for t in r.get("Timestamps", [])], list(r.get("Values", [])),
         sorted((m.get("Code"), m.get("Value")) for m in r.get("Messages", [])))
        for r in results
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:metrics",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """One LAMBDA() query yields one GetMetricData result per series the connector returns,
    each under the query's Id with the connector's label, status code and messages, and a
    PartialData series also carries CloudWatch's own Lambda message naming that status.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cw = ctx.client("cloudwatch")

    role = ctx.unique_name("sim2real-xsvc-cwpart-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-cwpart-")[:64]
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
    stamps = [first_s + n * _STEP for n in range(_SLOTS)]
    note = ctx.unique_name("Shard")
    want = [
        ("feed", "part", "PartialData", stamps[:1], [0.5], sorted([
            ("Lambda", "The Lambda function returned StatusCode 'PartialData'"),
            (note, "backend shard offline"),
        ])),
        ("feed", "whole", "Complete", stamps, [10.0 * (n + 1) for n in range(_SLOTS)], []),
    ]

    got = None
    # The new resource-policy statement takes a moment to reach CloudWatch.
    for attempt in range(8):
        got = _flatten(cw.get_metric_data(
            MetricDataQueries=[{"Id": "feed", "Expression": f'LAMBDA("{fn}", "{note}")',
                                "Period": _STEP, "ReturnData": True}],
            StartTime=datetime.fromtimestamp(first_s, timezone.utc),
            EndTime=datetime.fromtimestamp(top, timezone.utc), ScanBy="TimestampAscending",
        )["MetricDataResults"])
        if got == want:
            break
        time.sleep(min(2 ** attempt, 8))
    assert len(got) == 2, f"expected two series from the one query, got {len(got)}: {got!r}"
    assert got[1] == want[1], f"complete series: expected {want[1]!r}, got {got[1]!r}"
    assert got[0] == want[0], f"partial series: expected {want[0]!r}, got {got[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
