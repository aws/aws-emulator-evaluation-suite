"""current-metric-data-sort-follows-tasks-just-queued."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "current-metric-data-sort-follows-tasks-just-queued"
GROUP = "pagination"
SERVICES = ["connect"]

_GONE = ("ResourceNotFoundException",)
_METRIC = {"Name": "CONTACTS_IN_QUEUE", "Unit": "COUNT"}
_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _tolerant(undo, *missing: str):
    """Cleanup for ``undo`` that accepts only the resource's not-found codes."""

    def run_tolerant() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_tolerant


def _instance_ready(connect, iid, budget_s):
    """Return the instance status once creation has finished."""
    deadline = time.monotonic() + budget_s
    while True:
        st = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if st != "CREATION_IN_PROGRESS":
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"instance was {st!r} for all of {budget_s:.0f}s")
        time.sleep(2)


def _instance_gone(connect, iid, budget_s=420.0):
    """Delete the instance and read until DescribeInstance reports it not found."""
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
            raise AssertionError(f"instance described {budget_s:.0f}s after deletion")
        time.sleep(2)


def _logs_gone(logs, name, budget_s=150.0):
    """Remove the log group and confirm it on three successive reads."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        hit = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"] if g["logGroupName"] == name]
        if hit:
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
                raise AssertionError(f"log group {name!r} still present after {budget_s:.0f}s")
            time.sleep(2)


def _flow_into(queue_arn):
    """A flow whose only work is to put the contact in ``queue_arn``."""
    steps = [
        {
            "Identifier": "target",
            "Type": "UpdateContactTargetQueue",
            "Parameters": {"QueueId": queue_arn},
            "Transitions": {"NextAction": "transfer", "Errors": [{"NextAction": "close", "ErrorType": "NoMatchingError"}]},
        },
        {
            "Identifier": "transfer",
            "Type": "TransferContactToQueue",
            "Parameters": {},
            "Transitions": {
                "NextAction": "close",
                "Errors": [
                    {"NextAction": "close", "ErrorType": "QueueAtCapacity"},
                    {"NextAction": "close", "ErrorType": "NoMatchingError"},
                ],
            },
        },
        {"Identifier": "close", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
    ]
    return json.dumps({"Version": "2019-10-30", "StartAction": "target", "Actions": steps})


def _ranked(connect, base, order):
    """[(queue id, CONTACTS_IN_QUEUE)] in the order GetCurrentMetricData sorts them."""
    page = connect.get_current_metric_data(
        **base, SortCriteria=[{"SortByMetric": "CONTACTS_IN_QUEUE", "SortOrder": order}]
    )
    assert "NextToken" not in page, "two queues at MaxResults=100 still returned a NextToken"
    out = []
    for row in page["MetricResults"]:
        assert row["Collections"][0]["Metric"] == _METRIC, f"metric {row['Collections']!r}"
        out.append((row["Dimensions"]["Queue"]["Id"], row["Collections"][0]["Value"]))
    return out


def _until_ranked(connect, base, order, want, budget_s=180.0):
    """Read the sorted metric until it equals ``want``; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _ranked(connect, base, order)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{order} order after {budget_s:.0f}s was {got!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetCurrentMetricData sorted by CONTACTS_IN_QUEUE lists queues in the order the tasks just
    queued in them make, both ways, and reorders once more tasks join the smaller queue.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-cmsort-")[:40].lower()

    # The instance's log group, reaped after the instance is gone.
    ctx.on_cleanup(lambda: _logs_gone(logs, f"/aws/connect/{alias}"))
    inst = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    iid = inst["Id"]
    ctx.on_cleanup(_tolerant(lambda: _instance_gone(connect, iid), *_GONE))
    assert isinstance(iid, str) and _ID.fullmatch(iid), f"CreateInstance Id {iid!r}"
    home = f"arn:[^:]+:connect:{re.escape(ctx.region)}:{re.escape(ctx.account)}:instance/{iid}"
    assert re.fullmatch(home, inst["Arn"]), f"CreateInstance Arn {inst['Arn']!r}"
    st = _instance_ready(connect, iid, 600.0)
    assert st == "ACTIVE", f"instance finished as {st!r}, expected 'ACTIVE'"

    week = ["MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"]
    sched = connect.create_hours_of_operation(
        InstanceId=iid,
        Name=ctx.unique_name("sim2real-daily-"),
        TimeZone="UTC",
        Config=[{"Day": d, "StartTime": {"Hours": 0, "Minutes": 0}, "EndTime": {"Hours": 23, "Minutes": 59}} for d in week],
        Tags={"sim2real": CHECK},
    )
    hoo = sched["HoursOfOperationId"]
    ctx.on_cleanup(
        _tolerant(lambda: connect.delete_hours_of_operation(InstanceId=iid, HoursOfOperationId=hoo), *_GONE)
    )
    assert isinstance(hoo, str) and _ID.fullmatch(hoo), f"HoursOfOperationId {hoo!r}"
    assert re.fullmatch(f"{home}/operating-hours/{hoo}", sched["HoursOfOperationArn"]), (
        f"HoursOfOperationArn {sched['HoursOfOperationArn']!r}"
    )

    flows = {}
    for label in ("small", "large"):
        q = connect.create_queue(
            InstanceId=iid, Name=f"sim2real-{label}", HoursOfOperationId=hoo, Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(
            _tolerant(lambda qid=q["QueueId"]: connect.delete_queue(InstanceId=iid, QueueId=qid), *_GONE)
        )
        assert isinstance(q["QueueId"], str) and _ID.fullmatch(q["QueueId"]), f"QueueId {q['QueueId']!r}"
        assert re.fullmatch(f"{home}/queue/{q['QueueId']}", q["QueueArn"]), f"QueueArn {q['QueueArn']!r}"
        cf = connect.create_contact_flow(
            InstanceId=iid,
            Name=f"sim2real-into-{label}",
            Type="CONTACT_FLOW",
            Content=_flow_into(q["QueueArn"]),
            Tags={"sim2real": CHECK},
        )
        fid = cf["ContactFlowId"]
        ctx.on_cleanup(
            _tolerant(lambda f=fid: connect.delete_contact_flow(InstanceId=iid, ContactFlowId=f), *_GONE)
        )
        assert isinstance(fid, str) and _ID.fullmatch(fid), f"ContactFlowId {fid!r}"
        assert re.fullmatch(f"{home}/contact-flow/{fid}", cf["ContactFlowArn"]), (
            f"ContactFlowArn {cf['ContactFlowArn']!r}"
        )
        flows[label] = (q["QueueId"], fid)

    def queue_tasks(label, count):
        for n in range(count):
            cid = connect.start_task_contact(
                InstanceId=iid, ContactFlowId=flows[label][1], Name=f"sim2real {label} task {n}"
            )["ContactId"]
            ctx.on_cleanup(
                _tolerant(
                    lambda c=cid: connect.stop_contact(InstanceId=iid, ContactId=c),
                    "ContactNotFoundException",
                    "ResourceNotFoundException",
                )
            )
            assert isinstance(cid, str) and cid, f"task contact id {cid!r}"

    small, large = flows["small"][0], flows["large"][0]
    base = {
        "InstanceId": iid,
        "Filters": {"Queues": [small, large], "Channels": ["TASK"]},
        "Groupings": ["QUEUE"],
        "CurrentMetrics": [_METRIC],
        "MaxResults": 100,
    }

    queue_tasks("small", 1)
    queue_tasks("large", 2)
    _until_ranked(connect, base, "DESCENDING", [(large, 2.0), (small, 1.0)])
    _until_ranked(connect, base, "ASCENDING", [(small, 1.0), (large, 2.0)])

    # Two more tasks in the smaller queue make it the larger one: the sort follows the write.
    queue_tasks("small", 2)
    _until_ranked(connect, base, "DESCENDING", [(small, 3.0), (large, 2.0)])
    _until_ranked(connect, base, "ASCENDING", [(large, 2.0), (small, 3.0)])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
