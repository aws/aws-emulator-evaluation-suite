"""lambda-data-source-line-feed-inside-a-quoted-argument-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-data-source-line-feed-inside-a-quoted-argument-rejected"
GROUP = "custom-data-source"
SERVICES = ["cloudwatch", "lambda"]

_STEP = 300
_SLOTS = 4

# The connector labels its one series with the text argument it received and answers 10, 20, ...
# on the requested grid.
_SOURCE = '''
def handler(event, context):
    ask = event["GetMetricDataRequest"]
    lo, hi, step = int(ask["StartTime"]), int(ask["EndTime"]), int(ask["Period"])
    text = ask["Arguments"][0]
    grid = list(range(lo, hi, step))
    stamps = grid
    values = [10.0 * (n + 1) for n in range(len(grid))]
    return {"MetricDataResults": [
        {"StatusCode": "Complete", "Label": text, "Timestamps": stamps, "Values": values}
    ]}
'''

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _gone_ok(undo, *missing):
    """A cleanup that runs ``undo()`` and treats only the named not-found codes as already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return call


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("connector.py", _SOURCE)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried while the fresh role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Handler="connector.handler",
                Role=role_arn, Code={"ZipFile": _bundle()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK, "cloudwatch:datasource": "custom"},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _wait_active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        if state == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function {name} reached state {state!r}, not Active")
        time.sleep(2)

def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected GetMetricData to be refused, it answered {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A line feed inside a quoted LAMBDA argument makes GetMetricData refuse the query as invalid
    syntax, while the same argument with a space reaches the connector and returns its series.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/CloudWatch_MultiDataSources-Connect-Custom.html
    """
    iam, lam, cw = ctx.client("iam"), ctx.client("lambda"), ctx.client("cloudwatch")
    role = ctx.unique_name("sim2real-xsvc-cwds-")
    fn = ctx.unique_name("sim2real-xsvc-cwds-")

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    _wait_active(lam, fn)
    lam.add_permission(
        FunctionName=fn, StatementId="cloudwatch-data-source", Action="lambda:InvokeFunction",
        Principal="lambda.datasource.cloudwatch.amazonaws.com", SourceAccount=ctx.account,
    )

    lo = (int(time.time()) // _STEP) * _STEP - 3 * 3600
    hi = lo + _SLOTS * _STEP
    grid = list(range(lo, hi, _STEP))

    def ask(expression):
        return cw.get_metric_data(
            MetricDataQueries=[{"Id": "src", "Expression": expression, "Period": _STEP,
                                "ReturnData": True}],
            StartTime=datetime.fromtimestamp(lo, tz=timezone.utc),
            EndTime=datetime.fromtimestamp(hi, tz=timezone.utc),
            ScanBy="TimestampAscending",
        )["MetricDataResults"]

    control = None
    for attempt in range(6):
        control = ask(f"LAMBDA('{fn}', 'north wing')")
        # The source-principal grant may take a moment to reach the invoke path.
        if control and control[0].get("StatusCode") != "Forbidden":
            break
        time.sleep(min(2 ** attempt, 10))
    shaped = [(r["Label"], r["StatusCode"], [int(t.timestamp()) for t in r["Timestamps"]], r["Values"])
              for r in control]
    assert shaped == [("north wing", "Complete", grid, [10.0 * (n + 1) for n in range(_SLOTS)])], (
        f"the control query must return the connector's series on the grid: {shaped!r}")

    got = _refusal(lambda: ask(f"LAMBDA('{fn}', 'north\nwing')"))
    assert got == ("ValidationError", "Error in expression 'src': Invalid syntax"), (
        f"a line feed inside the argument gave {got!r}")

    again = [(r["Label"], r["StatusCode"]) for r in ask(f"LAMBDA('{fn}', 'north wing')")]
    assert again == [("north wing", "Complete")], f"the control query after the refusal gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
