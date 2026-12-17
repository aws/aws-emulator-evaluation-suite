"""built-in-number-slot-rejects-a-reply-without-a-number-and-elicits-again."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "built-in-number-slot-rejects-a-reply-without-a-number-and-elicits-again"
GROUP = "runtime-recognition"
SERVICES = ["iam", "lexv2-models", "lexv2-runtime"]

_INTENT = "OrderParcels"
_SLOT = "parcels"

# Per locale: an opener naming no amount, the elicitation prompt, and pairs of a reply holding no
# number with the number reply that follows it in the same session and the digits it resolves to.
_LOCALES = {
    "en_US": {
        "opener": "send some parcels",
        "carrier": "send {} parcels",
        "prompt": "How many parcels?",
        "turns": [("blue", "nine", "9"), ("table", "thirty", "30")],
    },
    "es_US": {
        "opener": "enviar unos paquetes",
        "carrier": "enviar {} paquetes",
        "prompt": "Cuantos paquetes?",
        "turns": [("azul", "nueve", "9"), ("mesa", "treinta", "30")],
    },
    "de_DE": {
        "opener": "pakete verschicken",
        "carrier": "{} pakete verschicken",
        "prompt": "Wie viele Pakete?",
        "turns": [("blau", "neun", "9"), ("tisch", "dreißig", "30")],
    },
}

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _until(ctx, read, done, what, cap_s=600.0):
    """Poll ``read`` until ``done`` holds, backing off from 1 s to 8 s inside the check's time."""
    stop = time.monotonic() + _budget_s(ctx, cap_s)
    pause = 1.0
    seen = read()
    while not done(seen):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            note = f"stopped waiting for {what}; the last read was {seen!r}"
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(min(pause, remaining))
        pause = min(pause * 2, 8.0)
        seen = read()
    return seen


def _undo(fn, *gone_codes: str):
    """A teardown that treats only the named not-found codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _delete_bot_and_wait(ctx, lex, bot_id: str) -> None:
    """DeleteBot, then read until the bot is not found so its role is removed only afterwards."""
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def status():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return None

    _until(ctx, status, lambda s: s is None, "the bot deletion", cap_s=240.0)


def _all_pages(call, key: str, **kwargs) -> list:
    items, token = [], None
    while True:
        page = call(**kwargs, **({"nextToken": token} if token else {}))
        items.extend(page.get(key) or [])
        token = page.get("nextToken")
        if not token:
            return items


def _statuses(lex, bot_id: str) -> dict:
    summaries = _all_pages(
        lex.list_bot_locales, "botLocaleSummaries", botId=bot_id, botVersion="DRAFT", maxResults=50
    )
    return {s["localeId"]: s["botLocaleStatus"] for s in summaries}


def _parcel_intent(lex, bot_id: str, locale: str, spec: dict) -> None:
    """One intent with a required AMAZON.Number slot that elicitation cannot be interrupted from."""
    samples = [
        {"utterance": spec["opener"]},
        {"utterance": spec["carrier"].format("{" + _SLOT + "}")},
    ]
    intent_id = lex.create_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=locale,
        intentName=_INTENT,
        sampleUtterances=samples,
    )["intentId"]
    slot_id = lex.create_slot(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=locale,
        intentId=intent_id,
        slotName=_SLOT,
        slotTypeId="AMAZON.Number",
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": spec["prompt"]}}}],
                "maxRetries": 3,
                "allowInterrupt": False,
            },
        },
    )["slotId"]
    lex.update_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=locale,
        intentId=intent_id,
        intentName=_INTENT,
        sampleUtterances=samples,
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
    )


def _slot_value(state: dict):
    return ((state["intent"].get("slots") or {}).get(_SLOT) or {}).get("value")


def _eliciting(state: dict, where: str) -> None:
    action = state["dialogAction"]
    assert action["type"] == "ElicitSlot" and action.get("slotToElicit") == _SLOT, (
        f"{where}: the dialog action was {action!r}, expected ElicitSlot for {_SLOT!r}"
    )
    assert state["intent"]["name"] == _INTENT and state["intent"]["state"] == "InProgress", (
        f"{where}: the intent was {state['intent']!r}, expected {_INTENT!r} InProgress"
    )
    assert _slot_value(state) is None, (
        f"{where}: {_SLOT!r} holds {_slot_value(state)!r} although no number was given"
    )


def _first_turn(ctx, rt, bot_id: str, alias_id: str, locale: str, session: str, text: str) -> dict:
    """The session's first RecognizeText, retried within the run budget while the test alias has
    not yet enabled the just-built locale."""
    not_yet = f"The BotAliasId {alias_id} does not have Language {locale} enabled."
    stop = time.monotonic() + _budget_s(ctx, 300.0)
    pause = 1.0
    while True:
        try:
            return rt.recognize_text(
                botId=bot_id, botAliasId=alias_id, localeId=locale, sessionId=session, text=text
            )["sessionState"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err["Message"] != not_yet:
                raise
            remaining = stop - time.monotonic()
            if remaining <= 0:
                if _budget_spent(ctx):
                    raise TimeoutError(f"{locale} still not enabled on {alias_id}") from exc
                raise
        time.sleep(min(pause, max(remaining, 0.0)))
        pause = min(pause * 2, 8.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In en_US, es_US and de_DE an AMAZON.Number slot takes no value from a reply holding no number:
    the slot stays empty and is elicited again, and the number reply that follows fills it with its digits.
    """
    lex = ctx.client("lexv2-models")
    rt = ctx.client("lexv2-runtime")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lexrej-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexrej-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(
        _undo(lambda: _delete_bot_and_wait(ctx, lex, bot_id), "ResourceNotFoundException")
    )
    bot_status = _until(
        ctx,
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        "the bot to leave Creating",
    )
    assert bot_status == "Available", f"the bot settled at {bot_status!r}, not 'Available'"

    for locale in _LOCALES:
        lex.create_bot_locale(
            botId=bot_id, botVersion="DRAFT", localeId=locale, nluIntentConfidenceThreshold=0.40
        )
    created = _until(
        ctx,
        lambda: _statuses(lex, bot_id),
        lambda d: set(d) == set(_LOCALES) and "Creating" not in d.values(),
        "the locales to leave Creating",
    )
    assert created == {loc: "NotBuilt" for loc in _LOCALES}, (
        f"the new locales read {created!r}, expected each 'NotBuilt'"
    )
    for locale, spec in _LOCALES.items():
        _parcel_intent(lex, bot_id, locale, spec)
        lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=locale)
    unsettled = {"NotBuilt", "Building", "Processing", "ReadyExpressTesting"}
    built = _until(
        ctx,
        lambda: _statuses(lex, bot_id),
        lambda d: not unsettled & set(d.values()),
        "the locale builds",
    )
    assert built == {loc: "Built" for loc in _LOCALES}, (
        f"the builds ended at {built!r}, expected each locale 'Built'"
    )

    aliases = _all_pages(lex.list_bot_aliases, "botAliasSummaries", botId=bot_id, maxResults=50)
    assert [a["botVersion"] for a in aliases] == ["DRAFT"], (
        f"the new bot's aliases were {aliases!r}, expected one on DRAFT"
    )
    alias_id = aliases[0]["botAliasId"]

    for locale, spec in _LOCALES.items():
        for wrong, number, digits in spec["turns"]:
            where = f"{locale} {wrong!r}"
            session = ctx.unique_name("sim2real-rej-")

            def say(text, session=session, locale=locale):
                return rt.recognize_text(
                    botId=bot_id, botAliasId=alias_id, localeId=locale, sessionId=session, text=text
                )["sessionState"]

            opened = _first_turn(ctx, rt, bot_id, alias_id, locale, session, spec["opener"])
            _eliciting(opened, f"{locale} opener")
            _eliciting(say(wrong), where)
            held = rt.get_session(
                botId=bot_id, botAliasId=alias_id, localeId=locale, sessionId=session
            )["sessionState"]
            _eliciting(held, f"{where} read back by GetSession")

            filled = say(number)
            value = _slot_value(filled) or {}
            assert value.get("interpretedValue") == digits, (
                f"{locale}: after the refused reply, {number!r} resolved to {value!r}, "
                f"expected interpretedValue {digits!r}"
            )
            assert filled["intent"]["state"] == "ReadyForFulfillment", (
                f"{locale}: with {_SLOT!r} filled the intent is {filled['intent']['state']!r}, "
                "expected 'ReadyForFulfillment'"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
