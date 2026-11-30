"""get-metric-data-lambda-source-validation-error-refuses-request."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-metric-data-lambda-source-validation-error-refuses-request"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch"]

_STEP = 60
_POINTS = 4

# Data source handler: argument "ok" answers one point per requested period, valued
# offset + 10 * index; "reject" answers the documented Error object with Code Validation.
_SOURCE = '''
def handler(event, context):
    req = event["GetMetricDataRequest"]
    verdict, offset, note = req["Arguments"]
    if verdict == "reject":
        return {"Error": {"Code": "Validation", "Value": note}}
    first, last, step = int(req["StartTime"]), int(req["EndTime"]), int(req["Period"])
    times = list(range(first, last, step))
    return {"MetricDataResults": [{
        "Label": note,
        "Timestamps": times,
        "Values": [float(offset) + 10 * n for n in range(len(times))],
    }]}
'''


def _ignore_missing(fn, code: str):
    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run


def _drop_log_group(logs, group: str, budget_s: float = 60.0) -> None:
    """Delete ``group`` and return once two reads in a row no longer list it."""
    deadline = time.monotonic() + budget_s
    misses = 0
    while True:
        listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in listed):
            misses = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            misses += 1
            if misses == 2:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {group} still listed after {budget_s}s")
        time.sleep(2)


def _package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("source.py", _SOURCE)
    return out.getvalue()


def _make_function(lam, name: str, role_arn: str) -> None:
    """Create the function; a role IAM has not propagated yet is refused and retried."""
    for attempt in range(12):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="source.handler",
                Code={"ZipFile": _package()},
                Timeout=8,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "InvalidParameterValueException" and "assume" in err["Message"]
            if not retryable or attempt == 11:
                raise
            time.sleep(min(2.0 + attempt * 2, 10.0))  # IAM propagation has no readable condition


def _until_active(lam, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function reached state {state!r}, expected Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"function still {state!r} after {budget_s}s")
        time.sleep(2)


def _queries(fn: str, offset: int, note: str, *, with_reject: bool) -> list[dict]:
    queries = [{
        "Id": "good",
        "Expression": f'LAMBDA("{fn}", "ok", {offset}, "{note}")',
        "Period": _STEP,
    }]
    if with_reject:
        queries.append({
            "Id": "bad",
            "Expression": f'LAMBDA("{fn}", "reject", {offset}, "{note}")',
            "Period": _STEP,
        })
    return queries


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetMetricData is refused as a whole with ValidationError naming the query id and the data
    source's message when one LAMBDA query's data source answers an Error with code Validation,
    while the same request without that query returns the data source's series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Custom-Use.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    fn = ctx.unique_name("sim2real-cwval-")
    role = ctx.unique_name("sim2real-cwval-role-")
    note = ctx.unique_name("cluster-")
    offset = int(time.time()) % 500 + 1000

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
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{fn}"))
    _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=fn),
                                   "ResourceNotFoundException"))
    _until_active(lam, fn, min(120.0, ctx.time_left() / 3))
    lam.add_permission(
        FunctionName=fn,
        StatementId="metrics-data-source",
        Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com",
        SourceAccount=ctx.account,
    )

    aligned = int(time.time()) // _STEP * _STEP
    first = aligned - 8 * _STEP
    window = {
        "StartTime": datetime.fromtimestamp(first, tz=timezone.utc),
        "EndTime": datetime.fromtimestamp(first + _POINTS * _STEP, tz=timezone.utc),
    }
    expected = {first + n * _STEP: float(offset + 10 * n) for n in range(_POINTS)}

    def good_series() -> dict:
        resp = cw.get_metric_data(
            MetricDataQueries=_queries(fn, offset, note, with_reject=False), **window
        )
        (result,) = resp["MetricDataResults"]
        return result

    # Positive control; the invoke permission propagates with no readable condition, so the
    # series is read until it is no longer Forbidden, bounded by an attempt count.
    result: dict = {}
    for attempt in range(10):
        result = good_series()
        if result["StatusCode"] != "Forbidden":
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))

    def assert_series(res: dict, when: str) -> None:
        assert res["StatusCode"] == "Complete", f"{when}: status {res['StatusCode']!r}: {res!r}"
        got = {int(t.timestamp()): v for t, v in zip(res["Timestamps"], res["Values"])}
        assert got == expected, (
            f"{when}: series was {sorted(got.items())!r}, expected {sorted(expected.items())!r}"
        )

    assert_series(result, "before the refusal")

    # The one change: a sibling query whose data source answers Code Validation.
    try:
        cw.get_metric_data(MetricDataQueries=_queries(fn, offset, note, with_reject=True), **window)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    else:
        raise AssertionError("GetMetricData with a Validation data source error succeeded")
    assert got == ("ValidationError", f"Error in expression 'bad': {note}"), f"refusal was {got!r}"
    assert status == 400, f"refusal carried HTTP {status}, expected 400"

    # The identical request without the rejecting query still succeeds.
    assert_series(good_series(), "after the refusal")

    lam.delete_function(FunctionName=fn)
    for call in (
        lambda: lam.get_function_configuration(FunctionName=fn),
        lambda: lam.update_function_configuration(FunctionName=fn, MemorySize=256),
    ):
        try:
            call()
        except ClientError as exc:
            missing = exc.response["Error"]["Code"]
            assert missing == "ResourceNotFoundException", (
                f"call on the deleted function failed with {missing!r}, "
                "expected 'ResourceNotFoundException'"
            )
        else:
            raise AssertionError("call on the deleted function succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
