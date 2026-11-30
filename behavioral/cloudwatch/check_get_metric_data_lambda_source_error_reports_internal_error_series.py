"""get-metric-data-lambda-source-error-reports-internal-error-series."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-lambda-source-error-reports-internal-error-series"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch"]

_PERIOD = 60
_SPAN = 5
_FAULT_CODE = "UpstreamStoreUnreachable"

# The connector answers a GetMetricData event: "series" yields one aligned point per period,
# valued base + index; any other first argument is returned as the Code of the documented Error
# object instead of any data.
_CONNECTOR = '''
def handler(event, context):
    req = event["GetMetricDataRequest"]
    mode, token, base = req["Arguments"]
    if mode != "series":
        return {"Error": {"Code": mode, "Value": "store " + token + " did not answer"}}
    start, end, period = int(req["StartTime"]), int(req["EndTime"]), int(req["Period"])
    stamps = list(range(start, end, period))
    return {"MetricDataResults": [{
        "StatusCode": "Complete",
        "Label": "series-" + token,
        "Timestamps": stamps,
        "Values": [float(base) + i for i in range(len(stamps))],
    }]}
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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("connector.py", source)
    return buf.getvalue()


def _create_connector(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="connector.handler",
                Code={"ZipFile": _zip(_CONNECTOR)},
                Timeout=8,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)  # IAM propagation exposes no condition to poll
            delay = min(delay * 1.5, 10.0)


def _wait_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"connector function reached state {state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"connector function still {state!r} after {budget_s}s")
        time.sleep(2)


def _query(cw, fn: str, token: str, base: int, start: datetime, end: datetime) -> dict:
    resp = cw.get_metric_data(
        MetricDataQueries=[
            {
                "Id": "healthy",
                "Expression": f'LAMBDA("{fn}", "series", "{token}", {base})',
                "Period": _PERIOD,
            },
            {
                "Id": "broken",
                "Expression": f'LAMBDA("{fn}", "{_FAULT_CODE}", "{token}", {base})',
                "Period": _PERIOD,
            },
            {
                "Id": "denied",
                "Expression": f'LAMBDA("{fn}", "Forbidden", "{token}", {base})',
                "Period": _PERIOD,
            },
        ],
        StartTime=start,
        EndTime=end,
    )
    return {r["Id"]: r for r in resp["MetricDataResults"]}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom data source's Error object with a custom code comes back from GetMetricData as
    an InternalError series with no data and one with code Forbidden as a Forbidden series, while
    a sibling query on the same connector in the same request returns its complete series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    fn = ctx.unique_name("sim2real-cwds-")
    role = ctx.unique_name("sim2real-cwds-role-")
    token = ctx.unique_name("t")
    base = int(time.time()) % 900 + 100

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    ctx.on_cleanup(lambda g=f"/aws/lambda/{fn}": _reap_log_group(logs, g))
    _create_connector(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    _wait_active(lam, fn, min(120.0, ctx.time_left() / 3))

    lam.add_permission(
        FunctionName=fn,
        StatementId="cloudwatch-data-source",
        Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com",
        SourceAccount=ctx.account,
    )

    now = int(time.time()) // _PERIOD * _PERIOD
    start_s = now - 10 * _PERIOD
    start = datetime.fromtimestamp(start_s, tz=timezone.utc)
    end = datetime.fromtimestamp(start_s + _SPAN * _PERIOD, tz=timezone.utc)

    # The invoke permission propagates with no readable condition: poll until the healthy
    # query is no longer Forbidden, bounded by an attempt count.
    results: dict = {}
    for attempt in range(10):
        results = _query(cw, fn, token, base, start, end)
        if results["healthy"]["StatusCode"] != "Forbidden":
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    assert set(results) == {"healthy", "broken", "denied"}, f"result ids were {sorted(results)!r}"

    healthy = results["healthy"]
    assert healthy["StatusCode"] == "Complete", (
        f"healthy connector query reported {healthy['StatusCode']!r}: {healthy!r}"
    )
    points = {
        int(ts.timestamp()): v for ts, v in zip(healthy["Timestamps"], healthy["Values"])
    }
    expected = {start_s + i * _PERIOD: float(base + i) for i in range(_SPAN)}
    assert points == expected, (
        f"healthy series carried {sorted(points.items())!r}, expected {sorted(expected.items())!r}"
    )

    broken = results["broken"]
    assert broken["StatusCode"] == "InternalError", (
        f"connector error reported status {broken['StatusCode']!r}, expected 'InternalError': "
        f"{broken!r}"
    )
    assert broken["Timestamps"] == [] and broken["Values"] == [], (
        f"failed series still carried {len(broken['Timestamps'])} timestamp(s) and "
        f"{len(broken['Values'])} value(s)"
    )
    # The connector's own error is relayed beside CloudWatch's note on the translated status;
    # their order is not documented.
    messages = sorted((m["Code"], m["Value"]) for m in broken["Messages"])
    assert messages == sorted([
        (_FAULT_CODE, f"store {token} did not answer"),
        ("Lambda", "The Lambda function returned StatusCode 'InternalError'"),
    ]), f"failed series messages were {broken['Messages']!r}"

    denied = results["denied"]
    assert denied["StatusCode"] == "Forbidden", (
        f"connector Forbidden error reported status {denied['StatusCode']!r}, expected "
        f"'Forbidden': {denied!r}"
    )
    assert denied["Timestamps"] == [] and denied["Values"] == [], (
        f"denied series still carried {len(denied['Timestamps'])} timestamp(s) and "
        f"{len(denied['Values'])} value(s)"
    )
    denied_messages = sorted((m["Code"], m["Value"]) for m in denied["Messages"])
    assert ("Forbidden", f"store {token} did not answer") in denied_messages, (
        f"denied series messages were {denied['Messages']!r}"
    )

    lam.delete_function(FunctionName=fn)
    for probe in (
        lambda: lam.get_function(FunctionName=fn),
        lambda: lam.update_function_configuration(FunctionName=fn, Timeout=9),
    ):
        try:
            probe()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            assert code == "ResourceNotFoundException", (
                f"call on the deleted connector failed with {code!r}, "
                "expected 'ResourceNotFoundException'"
            )
        else:
            raise AssertionError("call on the deleted connector function succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
