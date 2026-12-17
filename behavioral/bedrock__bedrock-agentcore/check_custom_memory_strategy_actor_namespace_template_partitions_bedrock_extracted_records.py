"""custom-memory-strategy-actor-namespace-template-partitions-bedrock-extracted-records."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-memory-strategy-actor-namespace-template-partitions-bedrock-extracted-records"
GROUP = "memory-strategies"
SERVICES = ["bedrock", "bedrock-agentcore"]

_MODEL = "amazon.nova-lite-v1:0"
_TEMPLATE = "/users/{actorId}/travel_preferences/"
_ACTIVE_BUDGET_S = 300
_EXTRACT_BUDGET_S = 600
_EXTRACTION = (
    "Extract only the user's travel preferences: the airline they choose and the seat type "
    "(aisle, middle or window) they ask for. Ignore every other kind of preference."
)
_CONSOLIDATION = (
    "Add a travel preference that no stored memory holds yet, update one a new memory refines, "
    "and skip anything that is not about how the user travels."
)
_CONVERSATIONS = {
    "window": [
        ("USER", "Book me a flight to Lisbon next month. I always want a window seat."),
        ("ASSISTANT", "Noted: a window seat on your flight to Lisbon."),
        ("USER", "Thanks. Please remember that I prefer window seats on every flight I take."),
    ],
    "aisle": [
        ("USER", "Find me a flight to Oslo on Friday. I only ever sit in an aisle seat."),
        ("ASSISTANT", "Understood: an aisle seat on your flight to Oslo."),
        ("USER", "Good. Remember that I prefer aisle seats on every flight I take."),
    ],
}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A custom user-preference strategy whose extraction runs on a Bedrock model files each actor's
    records only under its namespace template with {actorId} replaced by that actor, so one actor's
    namespace lists only records drawn from that actor's own conversation.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/long-term-configuring-custom-strategies.html
    """
    bedrock = ctx.client("bedrock")
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    model = bedrock.get_foundation_model(modelIdentifier=_MODEL)["modelDetails"]
    assert model["modelId"] == _MODEL, f"Bedrock describes {model['modelId']!r}, expected {_MODEL!r}"
    assert "ON_DEMAND" in model["inferenceTypesSupported"], (
        f"{_MODEL!r} supports {model['inferenceTypesSupported']!r}, not on-demand inference"
    )
    partition = model["modelArn"].split(":")[1]

    role_arn = _execution_role(ctx, iam, partition)
    memory_id, strategy_id = _active_memory(ctx, control, role_arn)

    actors = {}
    for seat, turns in _CONVERSATIONS.items():
        actor = ctx.unique_name(f"traveller-{seat}-")
        _record_conversation(ctx, data, memory_id, actor, turns)
        actors[seat] = actor

    found = {seat: _records_under(ctx, data, memory_id, _TEMPLATE.replace("{actorId}", actor))
             for seat, actor in actors.items()}
    for seat, actor in actors.items():
        expected = _TEMPLATE.replace("{actorId}", actor)
        for rec in found[seat]:
            assert rec["namespaces"] == [expected], (
                f"a record listed for the {seat} actor sits under {rec['namespaces']!r}, expected [{expected!r}]"
            )
            assert rec["memoryStrategyId"] == strategy_id, (
                f"a record for the {seat} actor came from strategy {rec['memoryStrategyId']!r}"
            )
    for seat, records in found.items():
        for rec in records:
            rid = rec["memoryRecordId"]
            assert 40 <= len(rid) <= 50 and re.fullmatch(r"mem-[a-zA-Z0-9_-]+", rid), (
                f"a {seat} record id of {len(rid)} characters is not mem- plus its documented length"
            )
        other = "aisle" if seat == "window" else "window"
        texts = [rec["content"]["text"].lower() for rec in records]
        assert any(seat in text for text in texts), (
            f"none of the {seat} actor's {len(texts)} record(s) mentions its {seat} seat: {texts!r}"
        )
        assert not any(other in text for text in texts), (
            f"a record under the {seat} actor's namespace mentions the other actor's {other} seat: {texts!r}"
        )
    window_ids = {r["memoryRecordId"] for r in found["window"]}
    aisle_ids = {r["memoryRecordId"] for r in found["aisle"]}
    assert window_ids.isdisjoint(aisle_ids), (
        f"{len(window_ids & aisle_ids)} record(s) are listed under both actors' namespaces"
    )

    first = sorted(window_ids)[0]
    read = data.get_memory_record(memoryId=memory_id, memoryRecordId=first)["memoryRecord"]
    assert read["namespaces"] == [_TEMPLATE.replace("{actorId}", actors["window"])], (
        f"GetMemoryRecord files the record under {read['namespaces']!r}"
    )
    held = read["content"]["text"].lower()
    assert "window" in held and "aisle" not in held, (
        f"the window actor's record reads back {read['content']!r}, not its window seat alone"
    )


def _execution_role(ctx, iam, partition):
    """The memory's execution role: Bedrock inference on foundation models and this account's profiles."""
    name = ctx.unique_name("sim2real-xsvc-memrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    invoke = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        "Resource": [
            f"arn:{partition}:bedrock:*::foundation-model/*",
            f"arn:{partition}:bedrock:*:{ctx.account}:inference-profile/*",
        ],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="extract", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="extract"), "NoSuchEntity"
    ))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), arn
    return arn


def _active_memory(ctx, control, role_arn):
    """A memory with one custom user-preference strategy on the Bedrock model, settled ACTIVE."""
    strategy = {"customMemoryStrategy": {
        "name": "travel_preferences",
        "namespaceTemplates": [_TEMPLATE],
        "configuration": {"userPreferenceOverride": {
            "extraction": {"appendToPrompt": _EXTRACTION, "modelId": _MODEL},
            "consolidation": {"appendToPrompt": _CONSOLIDATION, "modelId": _MODEL},
        }},
    }}
    name = ctx.unique_name("sim2real_travel_").replace("-", "_")[:48]
    made = None
    for attempt in range(10):
        try:
            made = control.create_memory(
                name=name, eventExpiryDuration=3, memoryExecutionRoleArn=role_arn,
                memoryStrategies=[strategy], tags={"sim2real": CHECK},
            )["memory"]
            break
        except ClientError as exc:
            # A just-created execution role can take a few seconds to be accepted.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    memory_id = made["id"]
    ctx.on_cleanup(lambda: _remove_memory(ctx, control, memory_id))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", memory_id), f"memory id {memory_id!r}"

    got = _until(ctx, lambda: control.get_memory(memoryId=memory_id)["memory"],
                 lambda m: m["status"] != "CREATING", _ACTIVE_BUDGET_S, "the memory")
    assert got["status"] == "ACTIVE", f"the memory ended {got['status']!r}: {got.get('failureReason')!r}"
    strategies = got["strategies"]
    assert len(strategies) == 1, f"the memory reads back {len(strategies)} strategies"
    only = strategies[0]
    assert only["type"] == "CUSTOM", f"the strategy reads back as type {only['type']!r}"
    assert only["namespaceTemplates"] == [_TEMPLATE], (
        f"the strategy reads back templates {only['namespaceTemplates']!r}, expected [{_TEMPLATE!r}]"
    )
    strategy_id = only["strategyId"]
    assert re.fullmatch(r"travel_preferences-[a-zA-Z0-9]{10}", strategy_id), (
        f"the strategy id ({len(strategy_id)} characters) is not its name plus a ten-character suffix"
    )
    return memory_id, strategy_id


def _record_conversation(ctx, data, memory_id, actor, turns):
    """One short-term event per turn, in one session of ``actor``."""
    session = ctx.unique_name("trip-")
    for role, text in turns:
        made = data.create_event(
            memoryId=memory_id, actorId=actor, sessionId=session,
            eventTimestamp=datetime.now(timezone.utc),
            payload=[{"conversational": {"content": {"text": text}, "role": role}}],
        )["event"]
        assert made["actorId"] == actor, f"the event names actor {made['actorId']!r}, expected {actor!r}"
        assert made["sessionId"] == session, f"the event names session {made['sessionId']!r}"


def _records_under(ctx, data, memory_id, namespace):
    """Every long-term record listed under ``namespace``, once extraction has produced one."""
    def listed():
        out, token = [], None
        while True:
            page = data.list_memory_records(
                memoryId=memory_id, namespace=namespace, **({"nextToken": token} if token else {})
            )
            out.extend(page["memoryRecordSummaries"])
            token = page.get("nextToken")
            if not token:
                return out

    return _until(ctx, listed, bool, _EXTRACT_BUDGET_S, f"records under {namespace!r}")


def _until(ctx, read, done, budget_s, what):
    left = ctx.time_left()
    cap = budget_s if left is None else max(20.0, min(budget_s, left - 120.0))
    deadline = time.monotonic() + cap
    got = read()
    while not done(got):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {cap:.0f}s; last read {str(got)[:300]}")
        time.sleep(2)
        got = read()
    return got


def _remove_memory(ctx, control, memory_id):
    """Delete the memory once it leaves CREATING, then wait until it reads not found."""
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(60.0, left - 5.0))
    asked = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "DELETING"):
            try:
                control.delete_memory(memoryId=memory_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        time.sleep(2)
    raise AssertionError("the memory was still present when its delete budget ran out")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
