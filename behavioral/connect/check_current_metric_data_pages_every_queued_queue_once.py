"""current-metric-data-pages-every-queued-queue-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "current-metric-data-pages-every-queued-queue-once"
GROUP = "pagination"
SERVICES = ["connect"]

_NOT_FOUND = ("ResourceNotFoundException",)
_DAYS = ("SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY")
_QUEUES = 3
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _undo_unless_gone(undo, *gone: str):
    """Cleanup calling ``undo``: only the resource's not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _ready(connect, iid, budget_s):
    """The instance's status once CREATION_IN_PROGRESS is over."""
    limit = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"instance status still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_instance(connect, iid, budget_s=420.0):
    """DeleteInstance and wait for DescribeInstance to answer not-found."""
    connect.delete_instance(InstanceId=iid)
    limit = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _NOT_FOUND:
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"DeleteInstance left the instance readable for {budget_s:.0f}s")
        time.sleep(2)


def _sweep_log_group(logs, name, budget_s=150.0):
    """Delete the log group until three reads in a row no longer list it."""
    limit = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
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
        if absent < 3:
            if time.monotonic() > limit:
                raise AssertionError(f"log group {name!r} reappeared for {budget_s:.0f}s")
            time.sleep(2)


def _queue_flow(queue_arn):
    """Flow content that targets ``queue_arn`` and transfers the contact into it."""
    return json.dumps(
        {
            "Version": "2019-10-30",
            "StartAction": "pick-queue",
            "Actions": [
                {
                    "Identifier": "pick-queue",
                    "Type": "UpdateContactTargetQueue",
                    "Parameters": {"QueueId": queue_arn},
                    "Transitions": {
                        "NextAction": "enqueue",
                        "Errors": [{"NextAction": "hang-up", "ErrorType": "NoMatchingError"}],
                    },
                },
                {
                    "Identifier": "enqueue",
                    "Type": "TransferContactToQueue",
                    "Parameters": {},
                    "Transitions": {
                        "NextAction": "hang-up",
                        "Errors": [
                            {"NextAction": "hang-up", "ErrorType": "QueueAtCapacity"},
                            {"NextAction": "hang-up", "ErrorType": "NoMatchingError"},
                        ],
                    },
                },
                {"Identifier": "hang-up", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
            ],
        }
    )


def _pages(connect, request, cap=10):
    """Each GetCurrentMetricData page for ``request``, following NextToken until it is absent."""
    out = []
    token = None
    while True:
        more = {"NextToken": token} if token else {}
        page = connect.get_current_metric_data(**request, **more)
        out.append(page)
        token = page.get("NextToken")
        if not token:
            return out
        assert isinstance(token, str) and token, f"NextToken is not a non-empty string: {token!r}"
        if len(out) >= cap:
            raise AssertionError(f"GetCurrentMetricData still paging after {cap} pages")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetCurrentMetricData at MaxResults=1 over three queues that each hold a task returns one
    queue per page and, following NextToken until it is absent, every queue exactly once.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-cmpg-")[:40].lower()

    # The instance writes /aws/connect/<alias>; reaped after the instance itself is gone.
    ctx.on_cleanup(lambda: _sweep_log_group(logs, f"/aws/connect/{alias}"))
    born = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    iid = born["Id"]
    ctx.on_cleanup(_undo_unless_gone(lambda: _delete_instance(connect, iid), *_NOT_FOUND))
    assert isinstance(iid, str) and re.fullmatch(_UUID, iid), f"instance id {iid!r}"
    owner = rf"arn:[^:]+:connect:{re.escape(ctx.region)}:{re.escape(ctx.account)}:instance/{iid}"
    assert re.fullmatch(owner, born["Arn"]), f"instance ARN {born['Arn']!r}"
    status = _ready(connect, iid, 600.0)
    assert status == "ACTIVE", f"instance became {status!r}, expected 'ACTIVE'"

    always_open = [
        {"Day": day, "StartTime": {"Hours": 0, "Minutes": 0}, "EndTime": {"Hours": 23, "Minutes": 59}}
        for day in _DAYS
    ]
    opened = connect.create_hours_of_operation(
        InstanceId=iid,
        Name=ctx.unique_name("sim2real-open-"),
        TimeZone="UTC",
        Config=always_open,
        Tags={"sim2real": CHECK},
    )
    hours = opened["HoursOfOperationId"]
    ctx.on_cleanup(
        _undo_unless_gone(
            lambda: connect.delete_hours_of_operation(InstanceId=iid, HoursOfOperationId=hours),
            *_NOT_FOUND,
        )
    )
    assert isinstance(hours, str) and re.fullmatch(_UUID, hours), f"hours of operation id {hours!r}"
    assert re.fullmatch(rf"{owner}/operating-hours/{hours}", opened["HoursOfOperationArn"]), (
        f"hours of operation ARN {opened['HoursOfOperationArn']!r}"
    )

    queues = {}
    for n in range(_QUEUES):
        made = connect.create_queue(
            InstanceId=iid,
            Name=f"sim2real-lane-{n}",
            HoursOfOperationId=hours,
            Tags={"sim2real": CHECK},
        )
        qid = made["QueueId"]
        ctx.on_cleanup(
            _undo_unless_gone(lambda q=qid: connect.delete_queue(InstanceId=iid, QueueId=q), *_NOT_FOUND)
        )
        assert isinstance(qid, str) and re.fullmatch(_UUID, qid), f"queue id {qid!r}"
        assert re.fullmatch(rf"{owner}/queue/{qid}", made["QueueArn"]), f"queue ARN {made['QueueArn']!r}"
        queues[qid] = made["QueueArn"]

    for n, (qid, arn) in enumerate(queues.items()):
        drawn = connect.create_contact_flow(
            InstanceId=iid,
            Name=f"sim2real-to-lane-{n}",
            Type="CONTACT_FLOW",
            Content=_queue_flow(arn),
            Tags={"sim2real": CHECK},
        )
        flow = drawn["ContactFlowId"]
        ctx.on_cleanup(
            _undo_unless_gone(
                lambda f=flow: connect.delete_contact_flow(InstanceId=iid, ContactFlowId=f), *_NOT_FOUND
            )
        )
        assert isinstance(flow, str) and re.fullmatch(_UUID, flow), f"flow id {flow!r}"
        assert re.fullmatch(rf"{owner}/contact-flow/{flow}", drawn["ContactFlowArn"]), (
            f"flow ARN {drawn['ContactFlowArn']!r}"
        )
        contact = connect.start_task_contact(
            InstanceId=iid, ContactFlowId=flow, Name=f"sim2real task for lane {n}"
        )["ContactId"]
        ctx.on_cleanup(
            _undo_unless_gone(
                lambda c=contact: connect.stop_contact(InstanceId=iid, ContactId=c),
                "ContactNotFoundException",
                "ResourceNotFoundException",
            )
        )
        assert isinstance(contact, str) and contact, f"task contact id {contact!r}"

    request = {
        "InstanceId": iid,
        "Filters": {"Queues": list(queues), "Channels": ["TASK"]},
        "Groupings": ["QUEUE"],
        "CurrentMetrics": [{"Name": "CONTACTS_IN_QUEUE", "Unit": "COUNT"}],
        "MaxResults": 1,
    }

    # Real-time metrics trail the transfer by a moment: walk until each queue shows its task.
    limit = time.monotonic() + 180.0
    while True:
        pages = _pages(connect, request)
        rows = [r for p in pages for r in p["MetricResults"]]
        counts = {
            r["Dimensions"]["Queue"]["Id"]: [c["Value"] for c in r["Collections"]] for r in rows
        }
        if len(rows) == _QUEUES and set(counts) == set(queues) and all(v == [1.0] for v in counts.values()):
            break
        if time.monotonic() > limit:
            raise AssertionError(f"after 180s the walk held {len(rows)} rows with counts {counts!r}")
        time.sleep(2)

    sizes = [len(p["MetricResults"]) for p in pages]
    assert sizes == [1] * _QUEUES, f"page sizes {sizes!r}, expected one queue on each of {_QUEUES}"
    assert "NextToken" not in pages[-1], "the final page still carries a NextToken"
    ids = [r["Dimensions"]["Queue"]["Id"] for r in rows]
    assert len(set(ids)) == len(ids), f"a queue repeated across pages: {ids!r}"
    for r in rows:
        qid = r["Dimensions"]["Queue"]["Id"]
        assert r["Dimensions"]["Queue"]["Arn"] == queues[qid], (
            f"queue {qid!r} listed with ARN {r['Dimensions']['Queue']['Arn']!r}"
        )
        metric = r["Collections"][0]["Metric"]
        assert metric == {"Name": "CONTACTS_IN_QUEUE", "Unit": "COUNT"}, f"metric {metric!r}"

    # A page large enough for all of them agrees with the walk and carries no token.
    whole = connect.get_current_metric_data(**{**request, "MaxResults": 100})
    assert "NextToken" not in whole, "a page with room for every queue still carries a NextToken"
    whole_ids = sorted(r["Dimensions"]["Queue"]["Id"] for r in whole["MetricResults"])
    assert whole_ids == sorted(queues), f"single page listed {len(whole_ids)} queues {whole_ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
