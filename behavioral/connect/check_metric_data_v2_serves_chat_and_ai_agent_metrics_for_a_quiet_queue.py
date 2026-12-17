"""metric-data-v2-serves-chat-and-ai-agent-metrics-for-a-quiet-queue."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metric-data-v2-serves-chat-and-ai-agent-metrics-for-a-quiet-queue"
GROUP = "metrics"
SERVICES = ["connect"]

_MISSING = ("ResourceNotFoundException",)
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_CHAT_METRICS = (
    "AVG_MESSAGES",
    "AVG_CONTACT_FIRST_RESPONSE_TIME_AGENT",
    "AVG_CONVERSATION_CLOSE_TIME",
    "CONVERSATIONS_ABANDONED",
    "AVG_MESSAGES_CUSTOMER",
    "AVG_RESPONSE_TIME_CUSTOMER",
    "AVG_MESSAGES_AGENT",
    "AVG_MESSAGE_LENGTH_AGENT",
    "AVG_FIRST_RESPONSE_TIME_AGENT",
    "AVG_RESPONSE_TIME_AGENT",
    "AVG_MESSAGES_BOT",
)
_AI_METRIC = "AI_AGENT_RESPONSE_NOT_HELPFUL"
# One letter past a real identifier in each family: the neighbours no catalogue holds.
_UNKNOWN_METRIC = "AVG_MESSAGES_BOTS"
_UNKNOWN_AI_METRIC = "AI_AGENT_RESPONSE_NOT_HELPFULS"
_WEEK = ("MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY")


def _guarded(undo, *gone):
    """Cleanup that treats only the given not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return go


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted request fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, got {answer.get('MetricResults')!r}")


def _wait_active(connect, iid, budget_s):
    """Read the instance until it leaves CREATION_IN_PROGRESS; return its terminal status."""
    stop = time.monotonic() + budget_s
    while True:
        status = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if status != "CREATION_IN_PROGRESS":
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _remove_instance(connect, iid, budget_s=300.0):
    """DeleteInstance and read it until DescribeInstance reports it missing."""
    connect.delete_instance(InstanceId=iid)
    stop = time.monotonic() + budget_s
    while True:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _MISSING:
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")
        time.sleep(2)


def _scrub_log_group(logs, name, budget_s=120.0):
    """Delete the instance's flow log group until three reads in a row find none."""
    stop = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in listed):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetMetricDataV2 accepts the chat conversation metrics and AI_AGENT_RESPONSE_NOT_HELPFUL for a
    queue that carried no contact, answering an empty MetricResults list, and refuses a name one
    letter past a real one in either family with InvalidRequestException.
    """
    connect = ctx.client("connect")
    logs = ctx.client("logs")
    alias = ctx.unique_name("sim2real-mv2-").lower()[:40]
    label = {"sim2real": CHECK}

    ctx.on_cleanup(lambda: _scrub_log_group(logs, f"/aws/connect/{alias}"))
    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=alias,
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags=label,
    )
    iid, instance_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(_guarded(lambda: _remove_instance(connect, iid), *_MISSING))
    assert re.fullmatch(_UUID, iid), f"CreateInstance Id {iid!r} is not a UUID"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{re.escape(iid)}", instance_arn
    ), f"CreateInstance Arn {instance_arn!r} is not this instance's ARN"
    status = _wait_active(connect, iid, 600.0)
    assert status == "ACTIVE", f"new instance settled in {status!r}, expected 'ACTIVE'"

    hours = connect.create_hours_of_operation(
        InstanceId=iid,
        Name="sim2real-weekdays-and-weekend",
        TimeZone="UTC",
        Config=[
            {"Day": d, "StartTime": {"Hours": 8, "Minutes": 0}, "EndTime": {"Hours": 20, "Minutes": 0}}
            for d in _WEEK
        ],
        Tags=label,
    )["HoursOfOperationId"]
    ctx.on_cleanup(
        _guarded(lambda: connect.delete_hours_of_operation(InstanceId=iid, HoursOfOperationId=hours), *_MISSING)
    )
    assert re.fullmatch(_UUID, hours), f"CreateHoursOfOperation HoursOfOperationId {hours!r} is not a UUID"
    qid = connect.create_queue(
        InstanceId=iid, Name="sim2real-quiet-chat", HoursOfOperationId=hours, Tags=label
    )["QueueId"]
    ctx.on_cleanup(_guarded(lambda: connect.delete_queue(InstanceId=iid, QueueId=qid), *_MISSING))
    assert re.fullmatch(_UUID, qid), f"CreateQueue QueueId {qid!r} is not a UUID"

    end = datetime.datetime.now(datetime.timezone.utc).replace(second=0, microsecond=0)
    window = dict(
        ResourceArn=instance_arn,
        StartTime=end - datetime.timedelta(hours=6),
        EndTime=end,
        Interval={"IntervalPeriod": "TOTAL"},
        Filters=[
            {"FilterKey": "QUEUE", "FilterValues": [qid]},
            {"FilterKey": "CHANNEL", "FilterValues": ["CHAT"]},
        ],
        Groupings=["QUEUE"],
    )

    chat = connect.get_metric_data_v2(**window, Metrics=[{"Name": n} for n in _CHAT_METRICS])
    assert chat["MetricResults"] == [] and "NextToken" not in chat, (
        f"chat metrics for a queue with no contacts returned {chat['MetricResults']!r}, "
        f"next token present: {'NextToken' in chat!r}"
    )

    ai = connect.get_metric_data_v2(**window, Metrics=[{"Name": _AI_METRIC}])
    assert ai["MetricResults"] == [] and "NextToken" not in ai, (
        f"{_AI_METRIC} for a queue with no contacts returned {ai['MetricResults']!r}, "
        f"next token present: {'NextToken' in ai!r}"
    )

    mixed = [{"Name": n} for n in (*_CHAT_METRICS[:2], _UNKNOWN_METRIC)]
    got = _refused(lambda: connect.get_metric_data_v2(**window, Metrics=mixed))
    assert got == ("InvalidRequestException", f"Invalid metric name: {_UNKNOWN_METRIC}"), (
        f"a metric name no catalogue holds was answered with {got!r}"
    )

    stray_ai = [{"Name": _AI_METRIC}, {"Name": _UNKNOWN_AI_METRIC}]
    got_ai = _refused(lambda: connect.get_metric_data_v2(**window, Metrics=stray_ai))
    assert got_ai == ("InvalidRequestException", f"Invalid metric name: {_UNKNOWN_AI_METRIC}"), (
        f"an AI agent metric name no catalogue holds was answered with {got_ai!r}"
    )

    # The refusals leave the same request, without the stray name, answering as before.
    again = connect.get_metric_data_v2(**window, Metrics=mixed[:2])
    assert again["MetricResults"] == [], (
        f"the request without the unknown name returned {again['MetricResults']!r} after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
