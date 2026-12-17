"""deleted-workgroup-rejects-queries-while-its-data-usage-alarm-survives."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-workgroup-rejects-queries-while-its-data-usage-alarm-survives"
GROUP = "workgroup-lifecycle"
SERVICES = ["athena", "cloudwatch"]

_LABEL = [{"Key": "sim2real", "Value": "athena-wg-alarm"}]
_CUTOFF_BYTES = 10 * 1024 * 1024  # the documented per-query minimum
_ALARM_THRESHOLD = 5.0e9
_MISSING_WG = ("InvalidRequestException", "WorkGroup is not found.")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    """Remove every object the queries wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_workgroup(athena, name: str) -> None:
    """Delete the workgroup with its contents; an already-missing workgroup is fine."""
    try:
        athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) != _MISSING_WG:
            raise


def _run_query(ctx, athena, workgroup: str) -> str:
    """Run a constant SELECT in the workgroup and return its terminal state."""
    qid = athena.start_query_execution(QueryString="SELECT 7 AS n", WorkGroup=workgroup)[
        "QueryExecutionId"
    ]
    assert isinstance(qid, str) and _UUID.fullmatch(qid), f"QueryExecutionId is {qid!r}"
    deadline = time.monotonic() + min(180.0, max(10.0, (ctx.time_left() or 900.0) - 30))
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status["State"]
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid!r} still {status['State']!r} at the deadline")
        time.sleep(1)


def _the_alarm(cw, name: str) -> dict:
    alarms = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(alarms) == 1, f"DescribeAlarms for the data usage alarm returned {len(alarms)} alarms"
    return alarms[0]


def _make_workgroup(athena, name: str, bucket: str, cutoff: int | None) -> None:
    config = {
        "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
        "EnforceWorkGroupConfiguration": True,
        "PublishCloudWatchMetricsEnabled": True,
    }
    if cutoff is not None:
        config["BytesScannedCutoffPerQuery"] = cutoff
    athena.create_work_group(Name=name, Configuration=config, Tags=_LABEL)


@tags("axis:rejection", "cap:c3", "concern:metrics", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """Deleting a workgroup removes it and its per-query limit, so queries in it are refused, while
    its workgroup-wide data usage alarm stays in CloudWatch, still keyed to the workgroup name.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/deleting-workgroups.html
    Reference: https://docs.aws.amazon.com/athena/latest/ug/workgroups-setting-control-limits-cloudwatch.html
    """
    athena = ctx.client("athena")
    cw = ctx.client("cloudwatch")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-athwg-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})

    workgroup = ctx.unique_name("sim2real-xsvc-wg-")
    _make_workgroup(athena, workgroup, bucket, _CUTOFF_BYTES)
    ctx.on_cleanup(lambda w=workgroup: _drop_workgroup(athena, w))

    alarm = ctx.unique_name("sim2real-xsvc-wg-usage-")
    cw.put_metric_alarm(
        AlarmName=alarm,
        AlarmDescription="sim2real workgroup-wide data usage limit",
        Namespace="AWS/Athena",
        MetricName="ProcessedBytes",
        Dimensions=[{"Name": "WorkGroup", "Value": workgroup}],
        Statistic="Sum",
        Period=3600,
        EvaluationPeriods=1,
        Threshold=_ALARM_THRESHOLD,
        ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="notBreaching",
        Tags=_LABEL,
    )
    ctx.on_cleanup(_teardown(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]), "ResourceNotFound"))

    configured = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"]
    assert configured.get("BytesScannedCutoffPerQuery") == _CUTOFF_BYTES, (
        f"per-query limit read back as {configured.get('BytesScannedCutoffPerQuery')!r}, "
        f"expected {_CUTOFF_BYTES}"
    )
    state = _run_query(ctx, athena, workgroup)
    assert state == "SUCCEEDED", f"a query in the live workgroup ended {state!r}, expected SUCCEEDED"

    athena.delete_work_group(WorkGroup=workgroup, RecursiveDeleteOption=True)

    got = _refusal(lambda: athena.get_work_group(WorkGroup=workgroup))
    assert got == _MISSING_WG, f"GetWorkGroup on the deleted workgroup gave {got!r}, expected {_MISSING_WG!r}"
    got = _refusal(
        lambda: athena.start_query_execution(QueryString="SELECT 7 AS n", WorkGroup=workgroup)
    )
    assert got == _MISSING_WG, (
        f"StartQueryExecution in the deleted workgroup gave {got!r}, expected {_MISSING_WG!r}"
    )

    survivor = _the_alarm(cw, alarm)
    shape = (survivor["Namespace"], survivor["MetricName"], survivor["Dimensions"],
             survivor["Threshold"])
    expected = ("AWS/Athena", "ProcessedBytes", [{"Name": "WorkGroup", "Value": workgroup}],
                _ALARM_THRESHOLD)
    assert shape == expected, f"the data usage alarm after the delete reads {shape!r}, expected {expected!r}"
    by_metric = cw.describe_alarms_for_metric(
        Namespace="AWS/Athena", MetricName="ProcessedBytes", Statistic="Sum", Period=3600,
        Dimensions=[{"Name": "WorkGroup", "Value": workgroup}],
    )["MetricAlarms"]
    names = [a["AlarmName"] for a in by_metric]
    assert names == [alarm], f"DescribeAlarmsForMetric on the workgroup's metric names {names!r}"

    _make_workgroup(athena, workgroup, bucket, None)
    reborn = athena.get_work_group(WorkGroup=workgroup)["WorkGroup"]["Configuration"]
    assert "BytesScannedCutoffPerQuery" not in reborn, (
        f"a recreated workgroup carries a per-query limit {reborn.get('BytesScannedCutoffPerQuery')!r};"
        " the deleted workgroup's limit must not return"
    )
    state = _run_query(ctx, athena, workgroup)
    assert state == "SUCCEEDED", f"a query in the recreated workgroup ended {state!r}, expected SUCCEEDED"
    again = _the_alarm(cw, alarm)
    assert again["Dimensions"] == [{"Name": "WorkGroup", "Value": workgroup}], (
        f"the alarm's dimensions changed to {again['Dimensions']!r} across the recreate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
