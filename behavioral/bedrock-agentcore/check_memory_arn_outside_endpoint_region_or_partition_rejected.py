"""memory-arn-outside-endpoint-region-or-partition-rejected."""
from __future__ import annotations

import datetime as _dt
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memory-arn-outside-endpoint-region-or-partition-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore"]

_MEMORY_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")
_EVENT_ID = re.compile(r"[0-9]+#[a-fA-F0-9]+")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success raises naming its result."""
    try:
        outcome = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _memory_status(control, memory_id):
    try:
        return control.get_memory(memoryId=memory_id)["memory"]["status"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _drop_memory(control, memory_id, budget_s=300.0):
    """Delete once the memory leaves CREATING, then wait until GetMemory no longer finds it."""
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        status = _memory_status(control, memory_id)
        if status == "GONE":
            return
        if not asked and status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as err:
                if err.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still {status!r} after {budget_s:.0f}s of teardown")
        time.sleep(2)


def _active_memory(ctx, control):
    name = "sim2realarnx" + ctx.unique_name("").replace("-", "")[:20]
    memory = control.create_memory(
        name=name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]
    memory_id = memory["id"]
    ctx.on_cleanup(lambda: _drop_memory(control, memory_id))
    assert _MEMORY_ID.fullmatch(memory_id), f"CreateMemory returned a {len(memory_id)}-char id"
    deadline = time.monotonic() + 240
    while True:
        status = _memory_status(control, memory_id)
        if status == "ACTIVE":
            break
        assert status == "CREATING", f"the new memory reached {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, "the new memory stayed CREATING for 240s"
        time.sleep(2)
    return memory_id, memory["arn"]


def _assert_cross_region(got, what, own):
    """ValidationException: cross-Region calls are unsupported, against the ``own`` Region."""
    code, message = got
    assert code == "ValidationException", f"{what} gave code {code!r}: {message!r}"
    tail = f"' does not match the target service region '{own}'."
    lead = "Cross-region calls are not supported. Resource region '"
    assert message.startswith(lead) and message.endswith(tail), f"{what} gave {message!r}"


def _assert_cross_partition(got, what, own):
    """ValidationException: cross-partition calls are unsupported, against the ``own`` one."""
    code, message = got
    assert code == "ValidationException", f"{what} gave code {code!r}: {message!r}"
    tail = f"' does not match the target service partition '{own}'."
    lead = "Cross-partition calls are not supported. Resource partition '"
    assert message.startswith(lead) and message.endswith(tail), f"{what} gave {message!r}"


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetEvent and ListSessions read a memory named by its ARN in the endpoint's own Region, and
    refuse the same ARN rewritten to another Region or partition with ValidationException.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    memory_id, own_arn = _active_memory(ctx, control)
    home = own_arn.split(":")[1]
    expected = f"arn:{home}:bedrock-agentcore:{ctx.region}:{ctx.account}:memory/{memory_id}"
    assert own_arn == expected, (
        f"CreateMemory returned an ARN with service and Region {own_arn.split(':')[2:4]!r}"
    )

    actor = "arnreader" + ctx.unique_name("").replace("-", "")[:12]
    session = "talk" + actor[-10:]
    event_id = data.create_event(
        memoryId=memory_id, actorId=actor, sessionId=session,
        eventTimestamp=_dt.datetime.now(_dt.timezone.utc),
        payload=[{"conversational": {"content": {"text": "addressed by arn"}, "role": "USER"}}],
    )["event"]["eventId"]
    assert _EVENT_ID.fullmatch(event_id), (
        f"CreateEvent returned an event id of {len(event_id)} chars not <digits>#<hex>"
    )

    event = data.get_event(memoryId=own_arn, actorId=actor, sessionId=session,
                           eventId=event_id)["event"]
    assert (event["memoryId"], event["eventId"]) == (memory_id, event_id), (
        f"GetEvent by ARN returned memory {event['memoryId']!r} event {event['eventId']!r}"
    )
    deadline = time.monotonic() + 60
    while True:
        summaries = data.list_sessions(memoryId=own_arn, actorId=actor)["sessionSummaries"]
        listed = [s["sessionId"] for s in summaries]
        if listed == [session]:
            break
        assert time.monotonic() < deadline, f"ListSessions by ARN showed {listed!r}"
        time.sleep(2)

    # The foreign Region and partition under test: any value other than the endpoint's own. Only
    # a refused request names them; nothing is created or read there.
    elsewhere = "us-east-1" if ctx.region != "us-east-1" else "us-east-2"
    moved = own_arn.replace(f":{ctx.region}:", f":{elsewhere}:", 1)
    got = _refusal(lambda: data.get_event(memoryId=moved, actorId=actor, sessionId=session,
                                          eventId=event_id))
    _assert_cross_region(got, f"GetEvent on an ARN in {elsewhere}",
                         ctx.region)
    got = _refusal(lambda: data.list_sessions(memoryId=moved, actorId=actor))
    _assert_cross_region(got, f"ListSessions on an ARN in {elsewhere}",
                         ctx.region)

    foreign = "aws-cn" if home != "aws-cn" else "aws"
    crossed = own_arn.replace(f"arn:{home}:", f"arn:{foreign}:", 1)
    got = _refusal(lambda: data.get_event(memoryId=crossed, actorId=actor, sessionId=session,
                                          eventId=event_id))
    _assert_cross_partition(got, f"GetEvent on an {foreign} ARN", home)
    got = _refusal(lambda: data.list_sessions(memoryId=crossed, actorId=actor))
    _assert_cross_partition(got, f"ListSessions on an {foreign} ARN", home)

    # The refusals left the memory as it was: the bare id still reads the event and its session.
    still = data.get_event(memoryId=memory_id, actorId=actor, sessionId=session,
                           eventId=event_id)["event"]
    assert (still["memoryId"], still["eventId"]) == (memory_id, event_id), (
        "the event read back by bare id under another memory or event id"
    )
    texts = [p["conversational"]["content"]["text"] for p in still["payload"]]
    assert texts == ["addressed by arn"], f"the event read back with payload text {texts!r}"
    summaries = data.list_sessions(memoryId=memory_id, actorId=actor)["sessionSummaries"]
    listed = [s["sessionId"] for s in summaries]
    assert listed == [session], f"ListSessions by bare id showed {len(listed)} sessions, not 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
