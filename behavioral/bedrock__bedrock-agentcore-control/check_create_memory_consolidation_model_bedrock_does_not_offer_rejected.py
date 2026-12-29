"""create-memory-consolidation-model-bedrock-does-not-offer-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-memory-consolidation-model-bedrock-does-not-offer-rejected"
GROUP = "memory-strategy-override"
SERVICES = ["bedrock", "bedrock-agentcore-control"]

_OFFERED = "amazon.nova-lite-v1:0"
_UNOFFERED = "amazon.nova-lite-v7:0"
_PICK = "Keep only what the user says about the meals they like to order."
_MERGE = "When two notes disagree, keep the one the user stated most recently."


def _ignore_gone(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _strategy(merge_model: str) -> list:
    """One user-preference override whose consolidation step runs on ``merge_model``."""
    return [{"customMemoryStrategy": {
        "name": "MealNotes",
        "namespaceTemplates": ["/meals/{actorId}/"],
        "configuration": {"userPreferenceOverride": {
            "extraction": {"appendToPrompt": _PICK, "modelId": _OFFERED},
            "consolidation": {"appendToPrompt": _MERGE, "modelId": merge_model},
        }},
    }}]


def _role(ctx, model_arn: str) -> str:
    """A role the memory service assumes, allowed to invoke only the offered model."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-memjudge-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), arn
    iam.put_role_policy(RoleName=name, PolicyName="invoke-offered", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn}],
    }))
    ctx.on_cleanup(_ignore_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-offered"), "NoSuchEntity"))
    return arn


def _create(control, name: str, role_arn: str, merge_model: str) -> dict:
    """CreateMemory with the override strategy."""
    return control.create_memory(
        name=name, eventExpiryDuration=7, memoryExecutionRoleArn=role_arn,
        memoryStrategies=_strategy(merge_model), tags={"sim2real": CHECK},
    )["memory"]


def _create_once_role_usable(control, name: str, role_arn: str) -> dict:
    """Create the accepted memory, retrying a new role's not-yet-usable refusal (bounded)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return _create(control, name, role_arn, _OFFERED)
        except ClientError as exc:
            # IAM exposes no signal for when a new role becomes assumable by the service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    raise AssertionError("unreachable")


def _drop(control, memory_id: str) -> None:
    """Delete the memory once it is out of CREATING, then wait until it reads not found."""
    deadline = time.monotonic() + 240
    while True:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state != "CREATING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("memory never left CREATING before its delete")
        time.sleep(2)
    if state != "DELETING":
        control.delete_memory(memoryId=memory_id)
    while True:
        try:
            state = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still reads {state!r} after its delete")
        time.sleep(2)


def _names(control) -> list:
    """The ids of every memory ListMemories returns, across all pages."""
    return [m["id"] for page in control.get_paginator("list_memories").paginate()
            for m in page["memories"]]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateMemory checks a user-preference override's consolidation model with Bedrock: an id
    Bedrock refuses is rejected with ValidationException and no memory exists, while the same
    strategy consolidating with a model Bedrock offers becomes ACTIVE.
    """
    bedrock = ctx.client("bedrock")
    control = ctx.client("bedrock-agentcore-control")

    offered = bedrock.get_foundation_model(modelIdentifier=_OFFERED)["modelDetails"]
    assert offered["modelId"] == _OFFERED, f"Bedrock describes {offered['modelId']!r}"
    try:
        missing = bedrock.get_foundation_model(modelIdentifier=_UNOFFERED)
    except ClientError as exc:
        missing = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert missing == ("ValidationException", "The provided model identifier is invalid."), (
        f"Bedrock answered {missing!r} for the unoffered model id"
    )

    role_arn = _role(ctx, offered["modelArn"])
    stem = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_meals_"))[:40]
    kept_name, refused_name, after_name = stem + "_ok", stem + "_no", stem + "_after"

    made = _create_once_role_usable(control, kept_name, role_arn)
    kept_id = made["id"]
    ctx.on_cleanup(lambda mid=kept_id: _drop(control, mid))
    assert re.fullmatch(re.escape(kept_name) + r"-[a-zA-Z0-9]{10}", kept_id), f"memory id {kept_id!r}"
    deadline = time.monotonic() + 300
    while True:
        memory = control.get_memory(memoryId=kept_id)["memory"]
        if memory["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert memory["status"] == "ACTIVE", f"the offered-model memory ended {memory['status']!r}"
    assert [s["type"] for s in memory["strategies"]] == ["CUSTOM"], (
        f"stored strategy types {[s['type'] for s in memory['strategies']]!r}"
    )

    created_before = None
    try:
        created_before = _create(control, refused_name, role_arn, _UNOFFERED)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    if created_before is not None:
        ctx.on_cleanup(lambda mid=created_before["id"]: _drop(control, mid))
        raise AssertionError(f"a memory consolidating with {_UNOFFERED} was accepted: "
                             f"{created_before['status']!r}")
    expected = ("ValidationException", "Validation failed during CreateMemory: Invalid Bedrock model ID")
    assert got == expected, f"the unoffered consolidation model was refused as {got!r}, expected {expected!r}"

    # A memory accepted after the refusal: once the list shows it, a memory the refused call had
    # made would show too, so its absence is read no earlier than the list caught up.
    after = _create(control, after_name, role_arn, _OFFERED)
    after_id = after["id"]
    ctx.on_cleanup(lambda mid=after_id: _drop(control, mid))
    assert re.fullmatch(re.escape(after_name) + r"-[a-zA-Z0-9]{10}", after_id), f"memory id {after_id!r}"

    deadline = time.monotonic() + 60
    listed = _names(control)
    while after_id not in listed and time.monotonic() < deadline:
        time.sleep(2)  # a list read after the create may trail it
        listed = _names(control)
    assert listed.count(after_id) == 1, f"ListMemories holds the later memory {listed.count(after_id)} times"
    assert listed.count(kept_id) == 1, f"ListMemories holds the accepted memory {listed.count(kept_id)} times"
    strays = [m for m in listed if m.startswith(refused_name + "-")]
    assert strays == [], f"{len(strays)} memories exist under the refused name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
