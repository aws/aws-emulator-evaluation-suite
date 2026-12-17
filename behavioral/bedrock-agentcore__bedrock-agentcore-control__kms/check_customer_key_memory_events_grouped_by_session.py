"""customer-key-memory-events-grouped-by-session."""
from __future__ import annotations

import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-key-memory-events-grouped-by-session"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore", "bedrock-agentcore-control", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion that tolerates only a key already pending deletion.

    Its invalid-state refusal counts as done only for a key DescribeKey reads as pending
    deletion; any other state, or a failed read, raises the refusal.
    """
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc from None
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _memory_status(control, memory_id: str) -> str:
    return control.get_memory(memoryId=memory_id)["memory"]["status"]


def _until_active(control, memory_id: str, *, budget_s: float = 300.0) -> dict:
    """GetMemory until the memory leaves CREATING; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        memory = control.get_memory(memoryId=memory_id)["memory"]
        if memory["status"] != "CREATING":
            return memory
        if time.monotonic() > deadline:
            raise AssertionError(f"memory still CREATING after {budget_s}s")
        time.sleep(2)


def _drop_memory(control, memory_id: str, *, budget_s: float = 420.0) -> None:
    """DeleteMemory, then read until the memory is not found, so the key outlives it."""
    deadline = time.monotonic() + budget_s
    while _memory_status(control, memory_id) == "CREATING":
        if time.monotonic() > deadline:
            raise AssertionError("memory never left CREATING before its delete")
        time.sleep(2)
    control.delete_memory(memoryId=memory_id)
    while True:
        try:
            _memory_status(control, memory_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted memory still readable after {budget_s}s")
        time.sleep(2)


def _sessions(data, memory_id: str, actor: str) -> set[str]:
    """Every sessionId ListSessions reports for ``actor``, across pages."""
    found: set[str] = set()
    kwargs = {"memoryId": memory_id, "actorId": actor, "maxResults": 20}
    while True:
        page = data.list_sessions(**kwargs)
        found.update(s["sessionId"] for s in page["sessionSummaries"])
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _event_ids(data, memory_id: str, actor: str, session: str) -> set[str]:
    """Every eventId ListEvents reports for one actor and session, across pages."""
    found: set[str] = set()
    kwargs = {"memoryId": memory_id, "actorId": actor, "sessionId": session, "maxResults": 20}
    while True:
        page = data.list_events(**kwargs)
        found.update(e["eventId"] for e in page["events"])
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _until_equal(read, want, what: str, *, budget_s: float = 60.0):
    """Polls ``read()`` until it equals ``want``; raises quoting the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)


def _grants(kms, key_id: str) -> list[dict]:
    out: list[dict] = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        out.extend(page["Grants"])
    return out


def _say(text: str) -> list[dict]:
    return [{"conversational": {"role": "USER", "content": {"text": text}}}]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A memory encrypted under a customer managed key files each event under its sessionId:
    named and generated sessions list apart, each event reads back in its own session only.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/storage-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    key = kms.create_key(
        Description="sim2real customer key for a memory's events",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn, key_id = key["Arn"], key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))

    name = ctx.unique_name("sim2real_xsvc_mem").replace("-", "_")[:48]
    made = control.create_memory(name=name, eventExpiryDuration=7, encryptionKeyArn=key_arn,
                                 tags={"sim2real": CHECK})["memory"]
    memory_id = made["id"]
    ctx.on_cleanup(_teardown(lambda: _drop_memory(control, memory_id),
                             "ResourceNotFoundException"))
    memory = _until_active(control, memory_id)
    assert memory["status"] == "ACTIVE", f"memory settled in {memory['status']!r}"
    assert memory.get("encryptionKeyArn") == key_arn, (
        f"memory reports encryptionKeyArn {memory.get('encryptionKeyArn')!r}, not its own key"
    )

    actor = "patient-7"
    named = "visit-morning"
    stamp = datetime.now(timezone.utc)
    first = data.create_event(memoryId=memory_id, actorId=actor, sessionId=named,
                              eventTimestamp=stamp, payload=_say("my knee aches"))["event"]
    second = data.create_event(memoryId=memory_id, actorId=actor, sessionId=named,
                               eventTimestamp=stamp, payload=_say("since tuesday"))["event"]
    loose = data.create_event(memoryId=memory_id, actorId=actor, eventTimestamp=stamp,
                              payload=_say("unrelated question"))["event"]
    assert (first["sessionId"], second["sessionId"]) == (named, named), (
        f"events sent with sessionId {named!r} came back in "
        f"{(first['sessionId'], second['sessionId'])!r}"
    )
    generated = loose["sessionId"]
    assert generated and generated != named, (
        f"an event sent without a sessionId was filed under {generated!r}"
    )

    _until_equal(lambda: _sessions(data, memory_id, actor), {named, generated},
                 "ListSessions for the actor")
    _until_equal(lambda: _event_ids(data, memory_id, actor, named),
                 {first["eventId"], second["eventId"]}, f"ListEvents for session {named!r}")
    _until_equal(lambda: _event_ids(data, memory_id, actor, generated),
                 {loose["eventId"]}, "ListEvents for the generated session")

    read = data.get_event(memoryId=memory_id, actorId=actor, sessionId=named,
                          eventId=second["eventId"])["event"]
    text = read["payload"][0]["conversational"]["content"]["text"]
    assert text == "since tuesday", f"GetEvent returned text {text!r}"

    # The memory reaches its key through a grant to the Regional service principal.
    regional = f"bedrock-agentcore.{ctx.region}.amazonaws.com"
    own = [g for g in _grants(kms, key_id)
           if g.get("Name", "").endswith(f"-{memory_id}") and g["GranteePrincipal"] == regional]
    assert len(own) == 1, (
        f"{len(own)} grant(s) on the key name the memory and the Regional service principal; "
        f"grantees seen: {sorted(g['GranteePrincipal'] for g in _grants(kms, key_id))!r}"
    )
    ops = set(own[0]["Operations"])
    assert {"Decrypt", "GenerateDataKey"} <= ops, f"memory grant allows only {sorted(ops)!r}"
    assert own[0].get("RetiringPrincipal") == regional, (
        f"memory grant retires through {own[0].get('RetiringPrincipal')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
