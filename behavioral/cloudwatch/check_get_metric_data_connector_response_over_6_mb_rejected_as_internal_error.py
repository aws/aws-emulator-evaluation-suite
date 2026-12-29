"""get-metric-data-connector-response-over-6-mb-rejected-as-internal-error."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-connector-response-over-6-mb-rejected-as-internal-error"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch"]

_PERIOD = 60
_POINTS = 4
# Padding sizes in characters: none, well under the 6 MB response limit, and past it.
_SIZES = {"lean": 0, "under": 5_000_000, "over": 7_000_000}

# The connector answers with one aligned point per period, valued 1..n, and adds a padding
# field of the requested length so only the response size differs between the queries.
_SOURCE = '''
def handler(event, context):
    request = event["GetMetricDataRequest"]
    pad = int(request["Arguments"][0])
    first, last, step = int(request["StartTime"]), int(request["EndTime"]), int(request["Period"])
    stamps = list(range(first, last, step))
    body = {"MetricDataResults": [{
        "StatusCode": "Complete",
        "Label": "padded-" + str(pad),
        "Timestamps": stamps,
        "Values": [float(n + 1) for n in range(len(stamps))],
    }]}
    if pad:
        body["Padding"] = "p" * pad
    return body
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
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it absent; raise past the budget."""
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("padded.py", _SOURCE)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    """Create the connector, retrying only while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="padded.handler", Code={"ZipFile": _package()},
                Timeout=10, MemorySize=512, Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _wait_active(ctx, lam, name: str) -> None:
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    state = lam.get_function_configuration(FunctionName=name)["State"]
    while state == "Pending":
        if time.monotonic() > deadline:
            raise AssertionError(f"connector still Pending after {cap:.0f}s")
        time.sleep(2.0)
        state = lam.get_function_configuration(FunctionName=name)["State"]
    assert state == "Active", f"connector reached state {state!r}, expected Active"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A custom data source whose Lambda answer exceeds 6 MB comes back as an InternalError series
    with no data, while the same connector answering under the limit returns its complete series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")
    fn = ctx.unique_name("sim2real-cwbig-")
    role = ctx.unique_name("sim2real-cwbig-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an Arn of unexpected shape for role {role!r} in this account"
    )

    ctx.on_cleanup(lambda g=f"/aws/lambda/{fn}": _reap_log_group(logs, g))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn)
    lam.add_permission(
        FunctionName=fn, StatementId="metrics-data-source", Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com", SourceAccount=ctx.account,
    )

    first_s = int(time.time()) // _PERIOD * _PERIOD - 10 * _PERIOD
    start = datetime.fromtimestamp(first_s, tz=timezone.utc)
    end = datetime.fromtimestamp(first_s + _POINTS * _PERIOD, tz=timezone.utc)
    queries = [
        {"Id": qid, "Expression": f'LAMBDA("{fn}", {size})', "Period": _PERIOD}
        for qid, size in _SIZES.items()
    ]

    # The invoke permission has no readable propagation state: retry while the lean query is
    # Forbidden, bounded by an attempt count.
    results: dict = {}
    for attempt in range(10):
        answer = cw.get_metric_data(MetricDataQueries=queries, StartTime=start, EndTime=end)
        results = {r["Id"]: r for r in answer["MetricDataResults"]}
        if results.get("lean", {}).get("StatusCode") != "Forbidden":
            break
        time.sleep(min(2 ** attempt, 10))

    assert set(results) == set(_SIZES), f"result ids were {sorted(results)!r}"
    stamps = [datetime.fromtimestamp(first_s + i * _PERIOD, tz=timezone.utc) for i in range(_POINTS)]
    for qid in ("lean", "under"):
        got = results[qid]
        assert got["StatusCode"] == "Complete", f"{qid} query reported {got['StatusCode']!r}: {got!r}"
        series = sorted(zip((t.astimezone(timezone.utc) for t in got["Timestamps"]), got["Values"]))
        want = [(t, float(i + 1)) for i, t in enumerate(stamps)]
        assert series == want, f"{qid} query returned {series!r}, expected {want!r}"

    over = results["over"]
    assert over["StatusCode"] == "InternalError", (
        f"the answer past 6 MB reported {over['StatusCode']!r}, expected 'InternalError': {over!r}"
    )
    assert over["Timestamps"] == [] and over["Values"] == [], (
        f"the answer past 6 MB still returned data: {over['Timestamps']!r} {over['Values']!r}"
    )
    messages = sorted((m["Code"], m["Value"]) for m in over.get("Messages", []))
    assert messages == [("Lambda", "The Lambda function returned a response that is too large")], (
        f"messages on the series past 6 MB were {messages!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
