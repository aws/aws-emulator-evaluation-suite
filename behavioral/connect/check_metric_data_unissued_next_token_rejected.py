"""metric-data-unissued-next-token-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-data-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["connect"]

_GONE = ("ResourceNotFoundException",)
_FORGED = "sim2real-never-issued-page-token"
_TOKEN_REFUSAL = (
    "InvalidParameterException",
    "Invalid NextToken. The value of NextToken in the request must be the value of the"
    " NextToken returned in the response from the previous request.",
)
_WEEK = ("MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY")


def _undo(fn, *codes):
    """A cleanup that tolerates only the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the forged NextToken to be refused, got {result!r}")


def _settled(connect, iid, budget_s):
    """DescribeInstance until the instance leaves CREATION_IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        inst = connect.describe_instance(InstanceId=iid)["Instance"]
        if inst["InstanceStatus"] != "CREATION_IN_PROGRESS":
            return inst
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s}s")
        time.sleep(2)


def _drop_instance(connect, iid, budget_s=300.0):
    """DeleteInstance, then wait until DescribeInstance answers not-found."""
    connect.delete_instance(InstanceId=iid)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still describable {budget_s}s after DeleteInstance")
        time.sleep(2)


def _drop_log_group(logs, name, budget_s=120.0):
    """Delete the instance's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetMetricData and GetCurrentMetricData refuse a NextToken neither issued with
    InvalidParameterException, while the same request without it succeeds before and after.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-mtok-")[:40]

    # CreateInstance provisions /aws/connect/<alias>; reaped after the instance is gone.
    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/connect/{alias}"))
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    iid = made["Id"]
    ctx.on_cleanup(_undo(lambda: _drop_instance(connect, iid), *_GONE))
    status = _settled(connect, iid, 600.0)["InstanceStatus"]
    assert status == "ACTIVE", f"instance settled in {status!r}, expected 'ACTIVE'"

    hid = connect.create_hours_of_operation(
        InstanceId=iid,
        Name="sim2real-all-week",
        TimeZone="UTC",
        Config=[
            {"Day": d, "StartTime": {"Hours": 0, "Minutes": 0}, "EndTime": {"Hours": 23, "Minutes": 59}}
            for d in _WEEK
        ],
        Tags={"sim2real": CHECK},
    )["HoursOfOperationId"]
    ctx.on_cleanup(
        _undo(lambda: connect.delete_hours_of_operation(InstanceId=iid, HoursOfOperationId=hid), *_GONE)
    )
    qid = connect.create_queue(
        InstanceId=iid, Name="sim2real-metrics", HoursOfOperationId=hid, Tags={"sim2real": CHECK}
    )["QueueId"]
    ctx.on_cleanup(_undo(lambda: connect.delete_queue(InstanceId=iid, QueueId=qid), *_GONE))

    # Historical intervals are whole 5-minute marks inside the last 24 hours.
    end = datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
    end -= datetime.timedelta(minutes=end.minute % 5)
    historical = dict(
        InstanceId=iid,
        StartTime=end - datetime.timedelta(hours=1),
        EndTime=end,
        Filters={"Queues": [qid], "Channels": ["VOICE"]},
        Groupings=["QUEUE"],
        HistoricalMetrics=[{"Name": "CONTACTS_HANDLED", "Unit": "COUNT", "Statistic": "SUM"}],
        MaxResults=1,
    )
    current = dict(
        InstanceId=iid,
        Filters={"Queues": [qid], "Channels": ["VOICE"]},
        Groupings=["QUEUE"],
        CurrentMetrics=[{"Name": "AGENTS_ONLINE", "Unit": "COUNT"}],
        MaxResults=1,
    )

    for label, call, args in (
        ("GetMetricData", connect.get_metric_data, historical),
        ("GetCurrentMetricData", connect.get_current_metric_data, current),
    ):
        # A queue that has carried no contact has no metric rows and so no further page.
        before = call(**args)
        assert before["MetricResults"] == [] and "NextToken" not in before, (
            f"{label} for a queue with no contacts returned {before['MetricResults']!r}, "
            f"next token present: {'NextToken' in before!r}"
        )

        got = _refusal(lambda c=call, a=args: c(**a, NextToken=_FORGED))
        assert got == _TOKEN_REFUSAL, f"{label} answered a forged NextToken with {got!r}"

        after = call(**args)
        assert after["MetricResults"] == [] and "NextToken" not in after, (
            f"{label} without the token after the refusal returned {after['MetricResults']!r}, "
            f"next token present: {'NextToken' in after!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
