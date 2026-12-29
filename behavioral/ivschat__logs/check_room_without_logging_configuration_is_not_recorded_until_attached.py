"""room-without-logging-configuration-is-not-recorded-until-attached."""
from __future__ import annotations

import re
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "room-without-logging-configuration-is-not-recorded-until-attached"
GROUP = "logging"
SERVICES = ["ivschat", "logs"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float, share: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left * share))


def _recorded(logs, group: str) -> list:
    """(stream name, payload Id) for every chat record in the group."""
    out = []
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, logStreamNamePrefix="aws/IVSChatLogs/"
    )
    for page in pages:
        for ev in page["events"]:
            out.append((ev["logStreamName"], json.loads(ev["message"])["payload"]["Id"]))
    return out


def _until_recorded(ivschat, logs, group: str, room_arn: str, budget_s: float) -> None:
    """Send a marker event every 10 s until one of them is recorded."""
    deadline = time.monotonic() + budget_s
    markers: set = set()
    last_sent = None
    while True:
        if last_sent is None or time.monotonic() - last_sent >= 10:
            last_sent = time.monotonic()
            markers.add(ivschat.send_event(roomIdentifier=room_arn, eventName="sim2real_marker")["id"])
        if markers & {i for _, i in _recorded(logs, group)}:
            return
        assert len(markers) < 20 and time.monotonic() < deadline, (
            f"none of {len(markers)} marker events sent to an attached room was recorded"
        )
        time.sleep(2)


def _room(ivschat, ctx, configs: list) -> tuple:
    arn = ivschat.create_room(
        name=ctx.unique_name("sim2real-xsvc-chatroom"),
        loggingConfigurationIdentifiers=configs,
        tags={"sim2real": CHECK},
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: ivschat.delete_room(identifier=arn),
                             "ResourceNotFoundException"))
    m = re.fullmatch(
        rf"arn:aws[a-z-]*:ivschat:{re.escape(ctx.region)}:{ctx.account}:room/([a-zA-Z0-9]{{12}})",
        arn)
    assert m, f"room ARN has shape {arn!r}"
    return arn, m.group(1)


@tags("axis:negative-delivery", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Events sent to a room with no logging configuration are never written to the log group
    an attached sibling room records to; once UpdateRoom attaches it, its events are recorded too.

    Reference: https://docs.aws.amazon.com/ivs/latest/ChatUserGuide/chat-logging.html
    """
    ivschat = ctx.client("ivschat")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-xsvc-chatlog")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    cfg_arn = ivschat.create_logging_configuration(
        name=ctx.unique_name("sim2real-xsvc-chatcfg"),
        destinationConfiguration={"cloudWatchLogs": {"logGroupName": group}},
        tags={"sim2real": CHECK},
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: ivschat.delete_logging_configuration(identifier=cfg_arn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _budget(ctx, 120.0, 0.25)
    while (state := ivschat.get_logging_configuration(identifier=cfg_arn)["state"]) != "ACTIVE":
        assert state != "CREATE_FAILED" and time.monotonic() < deadline, (
            f"logging configuration state {state!r}"
        )
        time.sleep(2)

    logged_arn, logged_id = _room(ivschat, ctx, [cfg_arn])
    bare_arn, bare_id = _room(ivschat, ctx, [])
    _until_recorded(ivschat, logs, group, logged_arn, _budget(ctx, 240.0, 0.3))

    # The bare room was created beside the logged room, so its warm-up has elapsed by the time the
    # logged room's marker is recorded; the recording after UpdateRoom below is its positive control.
    # One event to each room in the same instant: the attached room's arrival bounds the window.
    bare_ids = {ivschat.send_event(roomIdentifier=bare_arn, eventName="sim2real_unlogged")["id"]}
    sent_at = time.monotonic()
    logged_event = ivschat.send_event(roomIdentifier=logged_arn, eventName="sim2real_logged")["id"]
    deadline = time.monotonic() + _budget(ctx, 120.0, 0.3)
    while logged_event not in {i for _, i in _recorded(logs, group)}:
        assert time.monotonic() < deadline, "the attached room's event was never recorded"
        time.sleep(1)
    latency = time.monotonic() - sent_at

    window_end = time.monotonic() + max(10.0, 3 * latency)
    leaked: list = []
    while True:
        leaked += [(s, i) for s, i in _recorded(logs, group)
                   if i in bare_ids or s.endswith(f"/room_{bare_id}")]
        if leaked or time.monotonic() >= window_end:
            break
        time.sleep(1)
    assert leaked == [], f"a room with no logging configuration was recorded: {leaked!r}"
    streams = {s for s, _ in _recorded(logs, group)}
    assert streams == {f"aws/IVSChatLogs/1.0/room_{logged_id}"}, (
        f"log streams written: {sorted(streams)!r}"
    )

    ivschat.update_room(identifier=bare_arn, loggingConfigurationIdentifiers=[cfg_arn])
    deadline = time.monotonic() + _budget(ctx, 60.0, 0.1)
    while (attached := ivschat.get_room(identifier=bare_arn)["loggingConfigurationIdentifiers"]) \
            != [cfg_arn]:
        assert time.monotonic() < deadline, f"GetRoom after attaching lists {attached!r}"
        time.sleep(1)
    _until_recorded(ivschat, logs, group, bare_arn, _budget(ctx, 240.0, 0.5))
    streams = {s for s, _ in _recorded(logs, group)}
    assert f"aws/IVSChatLogs/1.0/room_{bare_id}" in streams, (
        f"after attaching, log streams written: {sorted(streams)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
