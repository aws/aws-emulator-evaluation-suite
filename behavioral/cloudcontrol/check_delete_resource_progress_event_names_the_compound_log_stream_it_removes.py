"""delete-resource-progress-event-names-the-compound-log-stream-it-removes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-resource-progress-event-names-the-compound-log-stream-it-removes"
GROUP = "delete-progress"
SERVICES = ["cloudcontrol"]

STREAM_TYPE = "AWS::Logs::LogStream"
DONE_STATES = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
STARTING_STATES = {"PENDING", "IN_PROGRESS", "SUCCESS"}
REQUEST_TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _undo(action, *gone_codes):
    """Run ``action`` as teardown; only the listed not-found codes count as already deleted."""

    def runner():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return runner


def _final_event(cc, token, label):
    """Poll GetResourceRequestStatus for ``token`` until the request ends (at most 180 s)."""
    stop = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE_STATES:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still unfinished after 180 s: {event!r}")
        time.sleep(2)


def _stream_names(logs, group):
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    return {s["logStreamName"] for page in pages for s in page["logStreams"]}


def _until_streams(logs, group, wanted, label):
    """Poll the group's stream names until they equal ``wanted`` (at most 60 s)."""
    stop = time.monotonic() + 60
    while True:
        names = _stream_names(logs, group)
        if names == wanted:
            return names
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: the group lists streams {sorted(names)!r}, "
                                 f"expected {sorted(wanted)!r}")
        time.sleep(2)


def _messages(logs, group, stream):
    """The stream's messages, polled until at least one is readable (at most 60 s)."""
    stop = time.monotonic() + 60
    while True:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
        if events:
            return [e["message"] for e in events]
        if time.monotonic() > stop:
            raise AssertionError(f"stream {stream!r} served no events within 60 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteResource answers a ProgressEvent whose Operation, TypeName and compound Identifier name
    the log stream removed, its token resolves to the same request, and only that stream is gone.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/getting-started.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-cc-streams-")
    doomed, kept = "doomed-stream", "kept-stream"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    stamp = int(time.time() * 1000)
    for stream in (doomed, kept):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        logs.put_log_events(logGroupName=group, logStreamName=stream,
                            logEvents=[{"timestamp": stamp, "message": f"line for {stream}"}])
    _until_streams(logs, group, {doomed, kept}, "before the delete")

    identifier = f"{group}|{doomed}"
    started = cc.delete_resource(TypeName=STREAM_TYPE, Identifier=identifier)["ProgressEvent"]
    assert started.get("Operation") == "DELETE", (
        f"DeleteResource answered Operation {started.get('Operation')!r}, expected 'DELETE'"
    )
    assert started.get("TypeName") == STREAM_TYPE, (
        f"DeleteResource answered TypeName {started.get('TypeName')!r}, expected {STREAM_TYPE!r}"
    )
    assert started.get("Identifier") == identifier, (
        f"DeleteResource answered an Identifier of {len(str(started.get('Identifier')))} "
        f"characters that is not the group|stream identifier sent"
    )
    assert started.get("OperationStatus") in STARTING_STATES, (
        f"DeleteResource answered OperationStatus {started.get('OperationStatus')!r}"
    )
    token = started.get("RequestToken")
    assert isinstance(token, str) and REQUEST_TOKEN.fullmatch(token), (
        f"DeleteResource answered a RequestToken of {len(str(token))} characters, expected 1 to "
        f"128 characters of letters, digits, '+', '/', '=' or '-'"
    )

    ended = _final_event(cc, token, "log stream delete")
    assert ended["OperationStatus"] == "SUCCESS", f"the delete request ended {ended!r}"
    assert (ended.get("Operation"), ended.get("TypeName"), ended.get("RequestToken")) == (
        "DELETE", STREAM_TYPE, token), (
        f"the status read names Operation {ended.get('Operation')!r} and TypeName "
        f"{ended.get('TypeName')!r}, or another token, unlike the DeleteResource answer"
    )
    assert ended.get("Identifier") == identifier, (
        "the status read carries a different Identifier from the one DeleteResource answered"
    )

    _until_streams(logs, group, {kept}, "after the delete")
    survivor = _messages(logs, group, kept)
    assert survivor == [f"line for {kept}"], (
        f"the stream left in place reads {survivor!r}, expected its one line"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
