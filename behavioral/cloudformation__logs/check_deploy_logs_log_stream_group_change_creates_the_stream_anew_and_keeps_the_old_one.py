"""deploy-logs-log-stream-group-change-creates-the-stream-anew-and-keeps-the-old-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-logs-log-stream-group-change-creates-the-stream-anew-and-keeps-the-old-one"
GROUP = "deploy"
SERVICES = ["cloudformation", "logs"]

_STACK_WAIT_S = 600
_READ_WAIT_S = 60


def _template(home: str, away: str, stream: str, owner: str) -> str:
    """Two stack-owned groups and one stream placed in the group named by ``owner``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Home": {"Type": "AWS::Logs::LogGroup", "Properties": {"LogGroupName": home}},
            "Away": {"Type": "AWS::Logs::LogGroup", "Properties": {"LogGroupName": away}},
            "Stream": {
                "Type": "AWS::Logs::LogStream",
                "Properties": {"LogGroupName": {"Ref": owner}, "LogStreamName": stream},
            },
        },
    })


def _stack_status(cfn, stack_id: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS status and return where it landed."""
    give_up = time.monotonic() + _STACK_WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack status still {status!r} after {_STACK_WAIT_S}s")
        time.sleep(5)


def _described_change_set(cfn, change_set_id: str) -> dict:
    give_up = time.monotonic() + _STACK_WAIT_S
    while True:
        out = cfn.describe_change_set(ChangeSetName=change_set_id)
        if out["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return out
        if time.monotonic() > give_up:
            raise AssertionError(f"change set status still {out['Status']!r}")
        time.sleep(3)


def _stream_names(logs, group: str) -> list[str]:
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    return sorted(s["logStreamName"] for page in pages for s in page["logStreams"])


def _read(logs, group: str, stream: str) -> list[str]:
    page = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True)
    return [e["message"] for e in page["events"]]


def _converged(read, want):
    """The first read equal to ``want``, else the last read once the wait runs out."""
    give_up = time.monotonic() + _READ_WAIT_S
    while True:
        seen = read()
        if seen == want or time.monotonic() > give_up:
            return seen
        time.sleep(2)


def _unless_missing(undo, *gone_codes: str):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    landed = _stack_status(cfn, stack_id)
    if landed != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete landed in {landed!r}")


def _put(logs, group: str, stream: str, text: str) -> None:
    logs.put_log_events(logGroupName=group, logStreamName=stream,
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": text}])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Moving a template LogStream to another LogGroupName is a replacement that keeps the physical
    id: the stream is made empty in the new group and the old one stays, events intact, until the
    stack delete removes its group.
    """
    cfn = ctx.client("cloudformation")
    logs = ctx.client("logs")
    stack = ctx.unique_name("sim2real-xsvc-lsgroup-")
    home = ctx.unique_name("/sim2real-xsvc/lsgroup-home-")
    away = ctx.unique_name("/sim2real-xsvc/lsgroup-away-")
    stream = ctx.unique_name("sim2real-xsvc-mover-")

    for name in (home, away):  # stack-owned; these only act if the stack delete left one behind
        ctx.on_cleanup(_unless_missing(lambda n=name: logs.delete_log_group(logGroupName=n),
                                       "ResourceNotFoundException"))
    stack_id = cfn.create_stack(StackName=stack, TemplateBody=_template(home, away, stream, "Home"),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    landed = _stack_status(cfn, stack_id)
    assert landed == "CREATE_COMPLETE", f"stack create landed in {landed!r}"
    assert _converged(lambda: _stream_names(logs, away), []) == [], "the away group holds a stream"

    before = f"event in the home group for {stream}"
    _put(logs, home, stream, before)
    seen = _converged(lambda: _read(logs, home, stream), [before])
    assert seen == [before], f"home stream events read back as {seen!r}"

    change = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("move-"), ChangeSetType="UPDATE",
        TemplateBody=_template(home, away, stream, "Away"),
    )["Id"]
    described = _described_change_set(cfn, change)
    assert (described["Status"], described["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"move change set is {(described['Status'], described['ExecutionStatus'])!r}"
    )
    resource_changes = [c["ResourceChange"] for c in described["Changes"]]
    rows = [(r["LogicalResourceId"], r["Action"], r.get("Replacement")) for r in resource_changes]
    assert rows == [("Stream", "Modify", "True")], f"the move would change {rows!r}"
    targets = sorted(
        (d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in resource_changes[0]["Details"]
    )
    assert targets == [("Properties", "LogGroupName", "Always")], f"move details {targets!r}"

    cfn.execute_change_set(ChangeSetName=change)
    landed = _stack_status(cfn, stack_id)
    assert landed == "UPDATE_COMPLETE", f"stack update landed in {landed!r}"

    seen = _converged(lambda: _stream_names(logs, away), [stream])
    assert seen == [stream], f"away group streams after the move: {len(seen)}, ours {stream in seen}"
    # The replacement keeps the physical id (the stream name), so the old stream is not deleted.
    seen = _stream_names(logs, home)
    assert seen == [stream], f"home group streams after the move: {len(seen)}, ours {stream in seen}"
    assert _read(logs, home, stream) == [before], "the stream left in the home group lost its event"
    assert _read(logs, away, stream) == [], "the stream made in the away group carried events over"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Stream")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == stream, "the moved stream's physical id is not its unchanged LogStreamName"

    after = f"event in the away group for {stream}"
    _put(logs, away, stream, after)
    seen = _converged(lambda: _read(logs, away, stream), [after])
    assert seen == [after], f"away stream events read back as {seen!r}"

    _remove_stack(cfn, stack_id)
    for name in (home, away):
        rest = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        assert [g["logGroupName"] for g in rest] == [], "a log group outlived its stack's delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
