"""get-session-reports-a-declined-confirmation-as-a-failed-intent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-reports-a-declined-confirmation-as-a-failed-intent"
GROUP = "confirmation"
SERVICES = ["lexv2-runtime"]

_LOCALE = "en_US"
_TEXT = "text/plain; charset=utf-8"


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, budget_s=300.0):
    """Poll read() until done(value) holds and return the value; raise naming the last one."""
    left = ctx.time_left()
    if left is not None:
        budget_s = max(1.0, min(budget_s, left - 20.0))
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)


def _bot_role(ctx):
    """A role the Lex V2 service may assume for the check's bot; deleted after the bot is gone."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-lexrt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    _teardown(lambda: lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
              "ResourceNotFoundException")()

    def status():
        try:
            return lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _until(ctx, status, lambda s: s is None, f"deletion of bot {bot_id}", budget_s=120.0)


def _message(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}]}


def _serving_bot(ctx, define):
    """Create a bot with one en_US locale, let define(lm, bot_id) author it, build it.

    Returns (bot_id, alias_id) where alias_id is the bot's own DRAFT test alias.
    """
    lm = ctx.client("lexv2-models")
    role_arn = _bot_role(ctx)
    name = ctx.unique_name("sim2real-lexrt-bot-")
    bot_id = None
    for attempt in range(8):
        try:
            bot_id = lm.create_bot(botName=name, roleArn=role_arn,
                                   dataPrivacy={"childDirected": False},
                                   idleSessionTTLInSeconds=300,
                                   botTags={"sim2real": CHECK})["botId"]
            break
        except ClientError as exc:
            # A just-created role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    assert re.fullmatch(r"[0-9A-Z]{10}", bot_id), (
        f"CreateBot returned a bot id of {len(bot_id)} characters, expected 10 of [0-9A-Z]"
    )
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s in ("Available", "Failed"), f"bot {bot_id}")

    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)

    def locale_status():
        return lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                      localeId=_LOCALE)["botLocaleStatus"]

    _until(ctx, locale_status, lambda s: s in ("NotBuilt", "Failed"), f"locale on {bot_id}")
    define(lm, bot_id)
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(ctx, locale_status, lambda s: s in ("Built", "Failed"),
                   f"build of {_LOCALE} on {bot_id}")
    assert built == "Built", f"locale build ended {built!r}, expected 'Built'"

    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += [a["botAliasId"] for a in page["botAliasSummaries"]
                    if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"a new bot should carry one DRAFT alias, it has {len(aliases)}"
    assert re.fullmatch(r"[0-9A-Z]{10}", aliases[0]), (
        f"the DRAFT alias id has {len(aliases[0])} characters, expected 10 of [0-9A-Z]"
    )
    return bot_id, aliases[0]


_INTENT = "BookRoom"
_SLOT = "RoomKind"
_KINDS = ("single", "double", "suite")
_ASK_KIND = "Which kind of room?"
_CONFIRM = "Shall I book a {RoomKind} room?"
_DECLINED = "Fine, nothing was booked."
_BOOKED = "Your room is booked."


def _define(lm, bot_id):
    """One intent whose single required slot must be confirmed before it is fulfilled."""
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    kind = lm.create_slot_type(slotTypeName="RoomKindType",
                               slotTypeValues=[{"sampleValue": {"value": k}} for k in _KINDS],
                               valueSelectionSetting={"resolutionStrategy": "TopResolution"},
                               **where)["slotTypeId"]
    utterances = [{"utterance": "book a {RoomKind} room"}, {"utterance": "reserve a room"},
                  {"utterance": "i need a hotel room"}]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 **where)["intentId"]
    slot_id = lm.create_slot(
        slotName=_SLOT, intentId=intent_id, slotTypeId=kind,
        valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
            **_message(_ASK_KIND), "maxRetries": 1}},
        **where)["slotId"]
    lm.update_intent(
        intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
        intentConfirmationSetting={
            "promptSpecification": {**_message(_CONFIRM), "maxRetries": 1},
            "declinationResponse": _message(_DECLINED)},
        intentClosingSetting={"closingResponse": _message(_BOOKED)},
        **where)


def _says(turn):
    return [m.get("content") for m in turn.get("messages", [])]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Answering no to an intent's confirmation prompt ends that intent Failed and Denied.

    GetSession reads the Failed state back, while a twin session that answers yes is Fulfilled.
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    bot_id, alias_id = _serving_bot(ctx, _define)
    on = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    outcomes = {}
    for answer in ("no", "yes"):
        session = ctx.unique_name("sim2real-lexrt-s-")
        first = lr.recognize_text(sessionId=session, text="book a suite room", **on)
        step = first["sessionState"]["dialogAction"]["type"]
        assert step == "ConfirmIntent", (
            f"a fully slotted request should be confirmed first, got {step!r} saying {_says(first)!r}"
        )
        assert _says(first) == ["Shall I book a suite room?"], (
            f"confirmation prompt read {_says(first)!r}"
        )
        second = lr.recognize_text(sessionId=session, text=answer, **on)
        outcomes[answer] = (session, second)

    session, declined = outcomes["no"]
    said_no = declined["sessionState"]["intent"]
    assert (said_no["name"], said_no["state"], said_no["confirmationState"]) == (
        _INTENT, "Failed", "Denied"), f"after 'no' the intent is {said_no!r}"
    assert _says(declined) == [_DECLINED], f"after 'no' the bot said {_says(declined)!r}"
    assert declined["sessionState"]["dialogAction"]["type"] == "Close", (
        f"after 'no' the next step is {declined['sessionState']['dialogAction']!r}, expected Close"
    )

    stored = lr.get_session(sessionId=session, **on)["sessionState"]["intent"]
    assert (stored["name"], stored["state"], stored["confirmationState"]) == (
        _INTENT, "Failed", "Denied"), f"GetSession reads the declined intent as {stored!r}"
    kept = stored["slots"][_SLOT]["value"]["interpretedValue"]
    assert kept == "suite", f"the declined intent kept slot value {kept!r}, expected 'suite'"

    twin_session, confirmed = outcomes["yes"]
    said_yes = confirmed["sessionState"]["intent"]
    assert (said_yes["state"], said_yes["confirmationState"]) == ("Fulfilled", "Confirmed"), (
        f"after 'yes' the intent is {said_yes!r}"
    )
    assert _says(confirmed) == [_BOOKED], f"after 'yes' the bot said {_says(confirmed)!r}"
    twin = lr.get_session(sessionId=twin_session, **on)["sessionState"]["intent"]
    assert twin["state"] == "Fulfilled", f"GetSession reads the confirmed twin as {twin!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
