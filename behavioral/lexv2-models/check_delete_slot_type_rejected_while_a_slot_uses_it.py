"""delete-slot-type-rejected-while-a-slot-uses-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-slot-type-rejected-while-a-slot-uses-it"
GROUP = "slot-type-dependencies"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_DRAFT = "DRAFT"
_ID = re.compile(r"[0-9a-zA-Z]{10}")
_GONE = ("ResourceNotFoundException", "Failed to retrieve resource since it does not exist")
_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _gone_ok(undo, *codes):
    """Cleanup running ``undo``; only the named not-found codes count as already gone."""
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _settle(read, ready, budget_s, label):
    """Poll ``read`` until ``ready`` holds of its value; raise with the last value on timeout."""
    stop = time.monotonic() + budget_s
    value = read()
    while not ready(value):
        if time.monotonic() > stop:
            raise AssertionError(f"{label} did not settle in {budget_s}s; last saw {value!r}")
        time.sleep(2)
        value = read()
    return value


def _shaped(kind, value):
    """Return ``value`` after asserting it is a 10-character alphanumeric Lex V2 id."""
    assert isinstance(value, str) and _ID.fullmatch(value), f"the {kind} id came back as {value!r}"
    return value


def _refused(call):
    """(code, message, status) of the ClientError ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_bot(lex, bot_id):
    """Delete the bot with everything in it and wait until it no longer exists."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    stop = time.monotonic() + 50
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("bot still present 50s after DeleteBot")
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteSlotType is refused while a slot uses the slot type and leaves both in place;
    once DeleteSlot removes the slot, the identical DeleteSlotType succeeds and the type is gone.
    """
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role = ctx.unique_name("sim2real-lexdep-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description="sim2real slot type dependency bot role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = _shaped("bot", lex.create_bot(
        botName=ctx.unique_name("sim2real-lexdep-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"])
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lex, b))
    _settle(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
            lambda s: s == "Available", 120, "the bot")

    lex.create_bot_locale(botId=bot_id, botVersion=_DRAFT, localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    locale = _settle(lambda: lex.describe_bot_locale(botId=bot_id, botVersion=_DRAFT,
                                                     localeId=_LOCALE)["botLocaleStatus"],
                     lambda s: s in ("NotBuilt", "Failed"), 120, "the locale")
    assert locale == "NotBuilt", f"a new locale settled as {locale!r}, not NotBuilt"

    where = {"botId": bot_id, "botVersion": _DRAFT, "localeId": _LOCALE}
    type_id = _shaped("slot type", lex.create_slot_type(
        **where, slotTypeName="ShelfColour",
        slotTypeValues=[{"sampleValue": {"value": "teal"}}, {"sampleValue": {"value": "amber"}}],
        valueSelectionSetting={"resolutionStrategy": "OriginalValue"},
    )["slotTypeId"])
    intent_id = _shaped("intent", lex.create_intent(
        **where, intentName="PaintShelf",
        sampleUtterances=[{"utterance": "paint my shelf"}],
    )["intentId"])
    slot_id = _shaped("slot", lex.create_slot(
        **where, intentId=intent_id, slotName="colour", slotTypeId=type_id,
        valueElicitationSetting={
            "slotConstraint": "Optional",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": "Which colour?"}}}],
                "maxRetries": 1,
            },
        },
    )["slotId"])

    held = lex.describe_slot(**where, intentId=intent_id, slotId=slot_id)
    assert held["slotTypeId"] == type_id, (
        f"the slot references slot type {held['slotTypeId']!r}, not the one just created"
    )

    code, message, status = _refused(lambda: lex.delete_slot_type(**where, slotTypeId=type_id))
    assert (code, status) == ("ConflictException", 409), (
        f"deleting a slot type a slot uses was refused with {(code, status)!r}"
    )
    assert message.startswith("Resource in use: SlotType (id: ") and message.endswith(
        ") is being used by existing slots in the locale"
    ), f"the in-use refusal reads {message!r}"

    kept = lex.describe_slot_type(**where, slotTypeId=type_id)
    kept_values = sorted(v["sampleValue"]["value"] for v in kept["slotTypeValues"])
    assert kept_values == ["amber", "teal"], (
        f"after the refused delete the slot type holds values {kept_values!r}"
    )
    still = lex.describe_slot(**where, intentId=intent_id, slotId=slot_id)
    assert still["slotTypeId"] == type_id, (
        f"after the refused delete the slot references {still['slotTypeId']!r}"
    )

    lex.delete_slot(**where, intentId=intent_id, slotId=slot_id)
    code, message, _ = _refused(lambda: lex.describe_slot(**where, intentId=intent_id, slotId=slot_id))
    assert (code, message) == _GONE, f"a deleted slot read back as {(code, message)!r}"

    lex.delete_slot_type(**where, slotTypeId=type_id)
    code, message, _ = _refused(lambda: lex.describe_slot_type(**where, slotTypeId=type_id))
    assert (code, message) == _GONE, f"a deleted slot type read back as {(code, message)!r}"

    lex.delete_intent(**where, intentId=intent_id)
    code, message, _ = _refused(lambda: lex.describe_intent(**where, intentId=intent_id))
    assert (code, message) == _GONE, f"a deleted intent read back as {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
