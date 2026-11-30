"""deploy-logs-log-stream-name-change-replaces-and-deletes-the-old-stream."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-log-stream-name-change-replaces-and-deletes-the-old-stream"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_STACK_DEADLINE_S = 600
_READ_DEADLINE_S = 60
_STREAM_GONE = "The specified log stream does not exist."


def _body(group: str, stream: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {"Type": "AWS::Logs::LogGroup", "Properties": {"LogGroupName": group}},
            "Stream": {
                "Type": "AWS::Logs::LogStream",
                "Properties": {"LogGroupName": {"Ref": "Group"}, "LogStreamName": stream},
            },
        },
    })


def _settled(cfn, stack_id: str) -> str:
    """The stack's status once no operation is in progress (REVIEW_IN_PROGRESS included)."""
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_DEADLINE_S}s")
        time.sleep(5)


def _change_set_ready(cfn, change_set_id: str) -> dict:
    deadline = time.monotonic() + _STACK_DEADLINE_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=change_set_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_STACK_DEADLINE_S}s")
        time.sleep(3)


def _streams(logs, group: str) -> list[str]:
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    return sorted(s["logStreamName"] for page in pages for s in page["logStreams"])


def _messages(logs, group: str, stream: str) -> list[str]:
    out = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)
    return [e["message"] for e in out["events"]]


def _poll(read, want, deadline_s: float = _READ_DEADLINE_S):
    """Re-read until ``read()`` equals ``want`` or the deadline passes; return the last read."""
    deadline = time.monotonic() + deadline_s
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _settled(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Changing a template LogStream's LogStreamName is a replacement: the change set says so, and
    after the update only the new stream exists, the old one and its events are gone.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-lsname-")
    group = ctx.unique_name("/sim2real-xsvc/lsname-")
    first = ctx.unique_name("sim2real-xsvc-first-")
    second = ctx.unique_name("sim2real-xsvc-second-")
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    # The stack owns the group; this backstop runs after the stack delete.
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_body(group, first),
                                Tags=stack_tags)["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    status = _settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"

    kept = f"written before the rename {first}"
    logs.put_log_events(logGroupName=group, logStreamName=first,
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": kept}])
    got = _poll(lambda: _messages(logs, group, first), [kept])
    assert got == [kept], f"events of the first stream read back as {got!r}"

    cs_id = cfn.create_change_set(StackName=stack_id, ChangeSetName=f"rename-{second}"[:128],
                                  ChangeSetType="UPDATE", TemplateBody=_body(group, second),
                                  Tags=stack_tags)["Id"]
    cs = _change_set_ready(cfn, cs_id)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"update change set ended {(cs['Status'], cs['ExecutionStatus'])!r}"
    )
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes]
    assert summary == [("Stream", "Modify", "True")], f"change set resource changes {summary!r}"
    details = sorted(
        (d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in changes[0]["Details"]
    )
    assert details == [("Properties", "LogStreamName", "Always")], f"change details {details!r}"

    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settled(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"stack update ended {status!r}"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Stream")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second, (
        f"the stream's physical id is not the new LogStreamName (matches first: {physical == first})"
    )

    got = _poll(lambda: _streams(logs, group), [second])
    assert got == [second], (
        f"streams of the group after the rename: {len(got)}, new present {second in got}, "
        f"old present {first in got}"
    )
    assert _error(lambda: _messages(logs, group, first)) == (
        "ResourceNotFoundException", _STREAM_GONE
    ), "reading the replaced stream did not answer ResourceNotFoundException with its message"

    fresh = f"written after the rename {second}"
    logs.put_log_events(logGroupName=group, logStreamName=second,
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": fresh}])
    got = _poll(lambda: _messages(logs, group, second), [fresh])
    assert got == [fresh], f"events of the replacement stream read back as {got!r}"

    _delete_stack(cfn, stack_id)
    left = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    assert [g["logGroupName"] for g in left] == [], "the log group outlived its stack's delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
