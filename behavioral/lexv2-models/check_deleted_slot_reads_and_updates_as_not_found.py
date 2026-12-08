"""deleted-slot-reads-and-updates-as-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-slot-reads-and-updates-as-not-found"
GROUP = "lifecycle"
SERVICES = ["lexv2-models"]

_LOC = "en_US"
_ID = re.compile(r"^[0-9A-Z]{10}$")
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_GONE = ("ResourceNotFoundException",)
_BUSY = ("Creating", "Updating", "Versioning", "Importing", "Deleting")


def _budget(ctx, cap: float) -> float:
    """A wait bounded by the runner's remaining time when it reports one."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 30.0))


def _settle(read, done, what: str, budget_s: float):
    """Read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(call):
    """(code, message) of the ClientError call() raises; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded and returned {out!r}")


def _quiet(undo, *gone: str):
    """A teardown that ignores only the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot once it is idle and wait until DescribeBot no longer finds it."""
    deadline = time.monotonic() + _budget(ctx, 50.0)
    sent = False
    while time.monotonic() < deadline:
        try:
            status = lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        if not sent and status not in _BUSY:
            lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
            sent = True
        time.sleep(2)
    raise AssertionError(f"bot still present after its delete; sent={sent}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted slot reads as ResourceNotFoundException, an update of it fails its precondition, and
    ListSlots drops it, while its sibling slot stays readable and the freed name can be reused.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lexslot-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real lex slot lifecycle", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-slotbot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _remove_bot(ctx, lex, bot_id))
    assert _ID.match(bot_id), f"CreateBot returned botId {bot_id!r}, not 10 upper alphanumerics"
    state = _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s != "Creating", "the bot leaving Creating", _budget(ctx, 120.0))
    assert state == "Available", f"the new bot settled at {state!r}, expected 'Available'"

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC,
                          nluIntentConfidenceThreshold=0.4)
    loc = _settle(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOC),
        lambda d: d["botLocaleStatus"] != "Creating", "the locale leaving Creating",
        _budget(ctx, 120.0),
    )
    assert loc["botLocaleStatus"] == "NotBuilt", (
        f"the new locale settled at {loc['botLocaleStatus']!r}, expected 'NotBuilt'"
    )

    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOC}
    intent_id = lex.create_intent(
        **where, intentName="CountBoxes",
        sampleUtterances=[{"utterance": "count my boxes"}, {"utterance": "how many boxes"}],
    )["intentId"]
    assert _ID.match(intent_id), f"CreateIntent returned intentId {intent_id!r}"

    def _ask(text: str) -> dict:
        return {
            "slotConstraint": "Optional",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
                "maxRetries": 1,
            },
        }

    doomed = lex.create_slot(**where, intentId=intent_id, slotName="BoxCount",
                             slotTypeId="AMAZON.Number",
                             valueElicitationSetting=_ask("How many boxes?"))["slotId"]
    assert _ID.match(doomed), f"CreateSlot returned slotId {doomed!r}"
    kept = lex.create_slot(**where, intentId=intent_id, slotName="ShelfCount",
                           slotTypeId="AMAZON.Number",
                           valueElicitationSetting=_ask("How many shelves?"))["slotId"]
    assert _ID.match(kept), f"CreateSlot returned slotId {kept!r}"

    before = lex.describe_slot(**where, intentId=intent_id, slotId=doomed)
    assert (before["slotName"], before["slotTypeId"]) == ("BoxCount", "AMAZON.Number"), (
        f"DescribeSlot before the delete read {before['slotName']!r}/{before['slotTypeId']!r}"
    )

    lex.delete_slot(**where, intentId=intent_id, slotId=doomed)

    def _read_doomed():
        try:
            return lex.describe_slot(**where, intentId=intent_id, slotId=doomed)["slotName"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return None
            raise

    _settle(_read_doomed, lambda v: v is None, "DescribeSlot refusing the deleted slot",
            _budget(ctx, 60.0))
    got = _refusal(lambda: lex.describe_slot(**where, intentId=intent_id, slotId=doomed))
    assert got == ("ResourceNotFoundException",
                   "Failed to retrieve resource since it does not exist"), (
        f"DescribeSlot on the deleted slot answered {got!r}"
    )

    got = _refusal(lambda: lex.update_slot(
        **where, intentId=intent_id, slotId=doomed, slotName="BoxCount",
        slotTypeId="AMAZON.Number", valueElicitationSetting=_ask("How many boxes now?"),
    ))
    # The write path answers a missing slot as a failed precondition, not as not-found.
    assert got == ("PreconditionFailedException",
                   "Failed to retrieve resource since it does not exist"), (
        f"UpdateSlot on the deleted slot answered {got!r}"
    )

    listed = set()
    paging: dict = {}
    while True:
        page = lex.list_slots(**where, intentId=intent_id, maxResults=20, **paging)
        listed |= {s["slotId"] for s in page["slotSummaries"]}
        if not page.get("nextToken"):
            break
        paging = {"nextToken": page["nextToken"]}
    assert listed == {kept}, (
        f"ListSlots on the intent lists {len(listed)} slot(s); expected only the surviving one "
        f"(deleted listed: {doomed in listed}, survivor listed: {kept in listed})"
    )

    sibling = lex.describe_slot(**where, intentId=intent_id, slotId=kept)
    assert sibling["slotName"] == "ShelfCount", (
        f"the surviving slot reads as {sibling['slotName']!r}, expected 'ShelfCount'"
    )

    again = lex.create_slot(**where, intentId=intent_id, slotName="BoxCount",
                            slotTypeId="AMAZON.Number",
                            valueElicitationSetting=_ask("How many boxes?"))["slotId"]
    assert _ID.match(again) and again != doomed, (
        f"re-creating the freed name gave slotId shape-valid={bool(_ID.match(again))}, "
        f"same-as-deleted={again == doomed}; expected a new id"
    )
    reread = lex.describe_slot(**where, intentId=intent_id, slotId=again)
    assert reread["slotName"] == "BoxCount", (
        f"the re-created slot reads as {reread['slotName']!r}, expected 'BoxCount'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
