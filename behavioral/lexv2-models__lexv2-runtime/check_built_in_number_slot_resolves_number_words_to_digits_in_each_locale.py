"""built-in-number-slot-resolves-number-words-to-digits-in-each-locale."""

from __future__ import annotations

import json
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "built-in-number-slot-resolves-number-words-to-digits-in-each-locale"
GROUP = "runtime-recognition"
SERVICES = ["iam", "lexv2-models", "lexv2-runtime"]

_SLOT_TYPE = "AMAZON.Number"
_INTENT = "CountCrates"
_SLOT = "quantity"

# Per locale: the carrier phrase around the slot, the prompt, and fixed number words with the
# digits AMAZON.Number converts them to.
_MATRIX = {
    "en_US": {
        "template": "I need {} crates",
        "prompt": "How many crates?",
        "inputs": [
            ("seven", "7"),
            ("twelve", "12"),
            ("twenty", "20"),
            ("forty five", "45"),
            ("ninety", "90"),
            ("one hundred", "100"),
        ],
    },
    "es_US": {
        "template": "necesito {} cajas",
        "prompt": "Cuantas cajas?",
        "inputs": [
            ("siete", "7"),
            ("doce", "12"),
            ("veinte", "20"),
            ("cuarenta y cinco", "45"),
            ("noventa", "90"),
            ("cien", "100"),
        ],
    },
    "de_DE": {
        "template": "ich brauche {} kisten",
        "prompt": "Wie viele Kisten?",
        "inputs": [
            ("sieben", "7"),
            ("zwölf", "12"),
            ("zwanzig", "20"),
            ("fünfundvierzig", "45"),
            ("neunzig", "90"),
            ("hundert", "100"),
        ],
    },
}

_TRUST = {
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


def _poll(ctx, read, settled, what, cap_s=600.0):
    """Read until ``settled(value)``, backing off from 1 s to 8 s, within the check's own time."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    delay = 1.0
    value = read()
    while not settled(value):
        left = deadline - time.monotonic()
        if left <= 0:
            note = f"gave up waiting for {what}; last read was {value!r}"
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(min(delay, left))
        delay = min(delay * 2, 8.0)
        value = read()
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot and wait until it reads as not found, so its role outlives it."""
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)

    def gone():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _poll(ctx, gone, lambda s: s is None, "the bot to be deleted", cap_s=240.0)


def _paged(call, key: str, **kwargs) -> list:
    out, token = [], None
    while True:
        page = call(**kwargs, **({"nextToken": token} if token else {}))
        out += page.get(key) or []
        token = page.get("nextToken")
        if not token:
            return out


def _locale_states(lex, bot_id: str) -> dict:
    rows = _paged(
        lex.list_bot_locales, "botLocaleSummaries", botId=bot_id, botVersion="DRAFT", maxResults=50
    )
    return {r["localeId"]: r["botLocaleStatus"] for r in rows}


def _words(text: str) -> str:
    """Lower case, hyphens as spaces, other punctuation dropped, whitespace collapsed."""
    text = text.lower().replace("-", " ")
    text = "".join(ch for ch in text if ch not in string.punctuation)
    return " ".join(text.split())


def _author_locale(lex, bot_id: str, locale: str, spec: dict) -> None:
    """An intent whose one required slot is the built-in number type, prioritised for elicitation."""
    utterances = [{"utterance": spec["template"].format("{" + _SLOT + "}")}]
    intent_id = lex.create_intent(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=locale,
        intentName=_INTENT,
        sampleUtterances=utterances,
    )["intentId"]
    slot_id = lex.create_slot(
        botId=bot_id,
        botVersion="DRAFT",
        localeId=locale,
        intentId=intent_id,
        slotName=_SLOT,
        slotTypeId=_SLOT_TYPE,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": spec["prompt"]}}}],
                "maxRetries": 2,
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
        sampleUtterances=utterances,
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
    )


def _alias_serves(ctx, rt, bot_id: str, alias_id: str, locale: str, text: str) -> dict:
    """RecognizeText, waiting out the test alias enabling a just-built locale (bounded retries)."""
    lagging = f"The BotAliasId {alias_id} does not have Language {locale} enabled."
    pause = 1.0
    for attempt in range(10):
        try:
            return rt.recognize_text(
                botId=bot_id,
                botAliasId=alias_id,
                localeId=locale,
                sessionId=ctx.unique_name("sim2real-num-"),
                text=text,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err["Message"] != lagging or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "cap:c5", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In en_US, es_US and de_DE a slot of the listed AMAZON.Number type turns each fixed number
    phrase into its digits through RecognizeText, keeps the spoken span, and closes the intent.
    """
    lex = ctx.client("lexv2-models")
    rt = ctx.client("lexv2-runtime")
    iam = ctx.client("iam")

    for locale in _MATRIX:
        listed = _paged(
            lex.list_built_in_slot_types, "builtInSlotTypeSummaries", localeId=locale, maxResults=20
        )
        signatures = sorted(s["slotTypeSignature"] for s in listed)
        assert _SLOT_TYPE in signatures, (
            f"ListBuiltInSlotTypes for {locale} does not list {_SLOT_TYPE}: {signatures!r}"
        )

    role = ctx.unique_name("sim2real-lexnum-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Description=f"sim2real {CHECK}",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexnum-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(_teardown(lambda: _drop_bot(ctx, lex, bot_id), "ResourceNotFoundException"))
    status = _poll(
        ctx,
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        "the bot to leave Creating",
    )
    assert status == "Available", f"the bot settled at {status!r}, expected 'Available'"

    for locale in _MATRIX:
        lex.create_bot_locale(
            botId=bot_id, botVersion="DRAFT", localeId=locale, nluIntentConfidenceThreshold=0.40
        )
    states = _poll(
        ctx,
        lambda: _locale_states(lex, bot_id),
        lambda d: set(d) == set(_MATRIX) and "Creating" not in d.values(),
        "every locale to leave Creating",
    )
    assert states == {loc: "NotBuilt" for loc in _MATRIX}, (
        f"new locales settled at {states!r}, expected each 'NotBuilt'"
    )

    for locale, spec in _MATRIX.items():
        _author_locale(lex, bot_id, locale, spec)
    for locale in _MATRIX:
        lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=locale)
    pending = {"Building", "Processing", "ReadyExpressTesting", "NotBuilt"}
    states = _poll(
        ctx,
        lambda: _locale_states(lex, bot_id),
        lambda d: not pending & set(d.values()),
        "every locale build to settle",
    )
    assert states == {loc: "Built" for loc in _MATRIX}, (
        f"the builds settled at {states!r}, expected each locale 'Built'"
    )

    aliases = _paged(lex.list_bot_aliases, "botAliasSummaries", botId=bot_id, maxResults=50)
    assert [a["botVersion"] for a in aliases] == ["DRAFT"], (
        f"a new bot should carry one alias, on DRAFT; it carries {aliases!r}"
    )
    alias_id = aliases[0]["botAliasId"]

    for locale, spec in _MATRIX.items():
        misses = []
        for phrase, digits in spec["inputs"]:
            answer = _alias_serves(
                ctx, rt, bot_id, alias_id, locale, spec["template"].format(phrase)
            )
            session = answer["sessionId"]
            state = answer["sessionState"]
            assert state["intent"]["name"] == _INTENT, (
                f"{locale} {phrase!r}: the intent was {state['intent']['name']!r}, not {_INTENT!r}"
            )
            assert state["intent"]["state"] == "ReadyForFulfillment", (
                f"{locale} {phrase!r}: the intent is {state['intent']['state']!r}, expected "
                "'ReadyForFulfillment' once its only slot holds a number"
            )
            assert state["dialogAction"]["type"] == "Close", (
                f"{locale} {phrase!r}: the dialog action was {state['dialogAction']!r}, expected Close"
            )
            value = ((state["intent"].get("slots") or {}).get(_SLOT) or {}).get("value") or {}
            if value.get("interpretedValue") != digits or _words(
                value.get("originalValue", "")
            ) != _words(phrase):
                misses.append((phrase, digits, value))
        assert not misses, (
            f"{locale}: {len(misses)}/{len(spec['inputs'])} number phrases did not come back as "
            f"their digits and span: {misses!r}"
        )

        # The slot value is session state: a later read of the last session serves the same digits.
        held = rt.get_session(botId=bot_id, botAliasId=alias_id, localeId=locale, sessionId=session)
        held_value = held["sessionState"]["intent"]["slots"][_SLOT]["value"]["interpretedValue"]
        assert held_value == spec["inputs"][-1][1], (
            f"{locale}: GetSession holds {held_value!r}, expected {spec['inputs'][-1][1]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
