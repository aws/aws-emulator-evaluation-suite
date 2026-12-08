"""create-slot-plain-and-composite-settings-read-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-slot-plain-and-composite-settings-read-back"
GROUP = "slots"
SERVICES = ["lexv2-models"]

_ASSUME_BY_LEX = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_LOCALE_ID = "en_US"


def _poll(read, settled, what, budget_s=150.0):
    """Read until ``settled(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _gone(read, not_found, budget_s=50.0):
    """Poll ``read`` until it raises ``not_found``; raise if the resource is still there."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"resource still readable {budget_s}s after its delete")
        time.sleep(2)


def _bot_role(ctx) -> str:
    """An IAM role only Lex V2 may assume, owned and removed by this check."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-lexslot-")
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME_BY_LEX),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    assert arn.endswith(f":role/{role}"), f"CreateRole returned an ARN of unexpected shape {arn!r}"
    return arn


def _drop_bot(lex, bot_id) -> None:
    """Delete the bot and wait until DescribeBot no longer finds it, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(lambda: lex.describe_bot(botId=bot_id), "ResourceNotFoundException")


def _subset_mismatch(sent, got, path="") -> list:
    """Paths where ``got`` lacks or changes a value ``sent`` set; extra keys in ``got`` are allowed."""
    if isinstance(sent, dict):
        if not isinstance(got, dict):
            return [f"{path or '<root>'}: {got!r}"]
        out = []
        for key, value in sent.items():
            if key not in got:
                out.append(f"{path}.{key}: missing")
            else:
                out += _subset_mismatch(value, got[key], f"{path}.{key}")
        return out
    if isinstance(sent, list):
        if not isinstance(got, list) or len(got) != len(sent):
            return [f"{path}: {got!r}"]
        out = []
        for i, (a, b) in enumerate(zip(sent, got)):
            out += _subset_mismatch(a, b, f"{path}[{i}]")
        return out
    return [] if sent == got else [f"{path}: sent {sent!r}, read {got!r}"]


def _drop_slot_type(lex, where, slot_type_id) -> None:
    """Delete one slot type of this check; only its not-found code means it is already gone."""
    try:
        lex.delete_slot_type(**where, slotTypeId=slot_type_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_intent(lex, where, intent_id) -> None:
    """Delete this check's intent; only its not-found code means it is already gone."""
    try:
        lex.delete_intent(**where, intentId=intent_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_slot(lex, in_intent, slot_id) -> None:
    """Delete one slot of this check's intent; only its not-found code means it is gone."""
    try:
        lex.delete_slot(**in_intent, slotId=slot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _bot_with_locale(ctx, lex) -> str:
    """A bot of this check's own with an en_US DRAFT locale that has settled at NotBuilt."""
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexslot-bot-"),
        roleArn=_bot_role(ctx),
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert len(bot_id) == 10 and bot_id.isalnum(), f"CreateBot returned botId {bot_id!r}"
    bot = _poll(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] != "Creating",
                "the bot")
    assert bot["botStatus"] == "Available", f"bot settled at {bot['botStatus']!r}"
    lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE_ID, nluIntentConfidenceThreshold=0.4
    )
    locale = _poll(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE_ID),
        lambda d: d["botLocaleStatus"] != "Creating",
        "the locale",
    )
    assert locale["botLocaleStatus"] == "NotBuilt", f"locale settled at {locale['botLocaleStatus']!r}"
    return bot_id


def _ask(text: str) -> dict:
    return {
        "messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
        "maxRetries": 2,
        "allowInterrupt": True,
    }


def _slot_type(ctx, lex, where, **spec) -> str:
    sid = lex.create_slot_type(**where, **spec)["slotTypeId"]
    ctx.on_cleanup(lambda: _drop_slot_type(lex, where, sid))
    assert len(sid) == 10 and sid.isalnum(), f"CreateSlotType returned slotTypeId {sid!r}"
    return sid


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A multi-valued slot with a default and obfuscation off, and a composite slot with sub-slot
    specifications, each serve back every created member through DescribeSlot and ListSlots.
    """
    lex = ctx.client("lexv2-models")
    bot_id = _bot_with_locale(ctx, lex)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE_ID}

    topping = _slot_type(
        ctx, lex, where, slotTypeName="Topping",
        slotTypeValues=[{"sampleValue": {"value": "olives"}}, {"sampleValue": {"value": "basil"}}],
        valueSelectionSetting={"resolutionStrategy": "OriginalValue"},
    )
    crust = _slot_type(
        ctx, lex, where, slotTypeName="Crust",
        slotTypeValues=[{"sampleValue": {"value": "thin"}}, {"sampleValue": {"value": "deep"}}],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"},
    )
    combo = _slot_type(
        ctx, lex, where, slotTypeName="CrustAndCount",
        compositeSlotTypeSetting={"subSlots": [
            {"name": "Base", "slotTypeId": crust},
            {"name": "Pies", "slotTypeId": "AMAZON.Number"},
        ]},
    )
    intent_id = lex.create_intent(
        **where, intentName="OrderPie", sampleUtterances=[{"utterance": "order a pie"}]
    )["intentId"]
    ctx.on_cleanup(lambda: _drop_intent(lex, where, intent_id))
    assert len(intent_id) == 10 and intent_id.isalnum(), f"CreateIntent returned intentId {intent_id!r}"
    in_intent = {**where, "intentId": intent_id}

    plain = {
        "slotName": "Toppings",
        "description": "Every topping the caller names",
        "slotTypeId": topping,
        "valueElicitationSetting": {
            "slotConstraint": "Optional",
            "promptSpecification": _ask("Which toppings?"),
            "sampleUtterances": [{"utterance": "with {Toppings}"}],
            "defaultValueSpecification": {"defaultValueList": [{"defaultValue": "basil"}]},
        },
        "obfuscationSetting": {"obfuscationSettingType": "None"},
        "multipleValuesSetting": {"allowMultipleValues": True},
    }
    composite = {
        "slotName": "PieOrder",
        "description": "A crust with a number of pies",
        "slotTypeId": combo,
        "valueElicitationSetting": {
            "slotConstraint": "Required",
            "promptSpecification": _ask("Which crust, and how many?"),
        },
        "subSlotSetting": {
            "expression": "Base AND Pies",
            "slotSpecifications": {
                "Base": {"slotTypeId": crust,
                         "valueElicitationSetting": {"promptSpecification": _ask("Which crust?")}},
                "Pies": {"slotTypeId": "AMAZON.Number",
                         "valueElicitationSetting": {"promptSpecification": _ask("How many pies?")}},
            },
        },
    }
    made = {}
    for spec in (plain, composite):
        sid = lex.create_slot(**in_intent, **spec)["slotId"]
        ctx.on_cleanup(lambda s=sid: _drop_slot(lex, in_intent, s))
        assert len(sid) == 10 and sid.isalnum(), f"CreateSlot returned slotId {sid!r}"
        made[sid] = spec

    for sid, spec in made.items():
        got = lex.describe_slot(**in_intent, slotId=sid)
        assert got["slotId"] == sid, "DescribeSlot answered another slot id"
        drift = _subset_mismatch({**spec, **in_intent}, got)
        assert drift == [], f"DescribeSlot for {spec['slotName']} differs from its create: {drift}"

    summaries = []
    token = None
    while True:
        page = lex.list_slots(**in_intent, **({"nextToken": token} if token else {}))
        summaries += page["slotSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    listed = {s["slotId"]: (s["slotName"], s["slotTypeId"], s["slotConstraint"]) for s in summaries}
    expected = {
        sid: (spec["slotName"], spec["slotTypeId"], spec["valueElicitationSetting"]["slotConstraint"])
        for sid, spec in made.items()
    }
    assert listed == expected, f"ListSlots gave {listed!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
