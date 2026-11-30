"""get-session-interprets-an-intent-whose-slot-retries-ran-out-as-failed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-session-interprets-an-intent-whose-slot-retries-ran-out-as-failed"
GROUP = "slot-elicitation"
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


_INTENT = "OrderTicket"
_SLOT = "Seat"
_SEATS = ("aisle", "window", "middle")
_ASK_SEAT = "Aisle, window or middle?"
_ISSUED = "Your ticket is issued."
_OFF_LIST = "pineapple"
_GIVE_UP = "Sorry, that seat is not offered."


def _define(lm, bot_id):
    """One intent whose required slot accepts only its listed values, retried once, and whose
    failed capture ends the conversation."""
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    seat = lm.create_slot_type(slotTypeName="SeatType",
                               slotTypeValues=[{"sampleValue": {"value": s}} for s in _SEATS],
                               valueSelectionSetting={"resolutionStrategy": "TopResolution"},
                               **where)["slotTypeId"]
    utterances = [{"utterance": "order a ticket"}, {"utterance": "i want a {Seat} seat ticket"},
                  {"utterance": "get me a plane ticket"}]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 **where)["intentId"]
    slot_id = lm.create_slot(
        slotName=_SLOT, intentId=intent_id, slotTypeId=seat,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {**_message(_ASK_SEAT), "maxRetries": 1},
            "slotCaptureSetting": {
                "failureResponse": _message(_GIVE_UP),
                "failureNextStep": {"dialogAction": {"type": "EndConversation"}}}},
        **where)["slotId"]
    lm.update_intent(intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
                     slotPriorities=[{"priority": 1, "slotId": slot_id}],
                     intentClosingSetting={"closingResponse": _message(_ISSUED)}, **where)


def _ticket(interpretations):
    """The interpretation naming the ticket intent; fails when there is none."""
    hits = [i for i in interpretations if i["intent"]["name"] == _INTENT]
    assert len(hits) == 1, (
        f"expected one {_INTENT} interpretation, got {[i['intent']['name'] for i in interpretations]!r}"
    )
    return hits[0]["intent"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A required slot left unfilled past its retries, with an end-conversation failure step,
    ends the intent Failed.

    GetSession's interpretations carry the Failed intent; a twin given a listed value is Fulfilled.
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/API_runtime_GetSession.html
    """
    lr = ctx.client("lexv2-runtime")
    bot_id, alias_id = _serving_bot(ctx, _define)
    on = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    session = ctx.unique_name("sim2real-lexrt-s-")
    opened = lr.recognize_text(sessionId=session, text="order a ticket", **on)
    action = opened["sessionState"]["dialogAction"]
    assert (action["type"], action.get("slotToElicit")) == ("ElicitSlot", _SLOT), (
        f"the opening turn should elicit {_SLOT!r}, got {action!r}"
    )

    # maxRetries 1: the first unlisted answer is re-prompted, the second ends the attempt.
    turns = []
    for _ in range(2):
        turns.append(lr.recognize_text(sessionId=session, text=_OFF_LIST, **on))
    retried = turns[0]["sessionState"]
    assert (retried["dialogAction"]["type"], retried["intent"]["state"]) == (
        "ElicitSlot", "InProgress"), f"the first unlisted answer left {retried!r}"
    last = turns[1]["sessionState"]["intent"]
    assert (last["name"], last["state"]) == (_INTENT, "Failed"), (
        f"once the retry is spent the intent is {last!r}"
    )
    assert last["slots"][_SLOT] is None, f"the failed slot holds {last['slots'][_SLOT]!r}"
    said = [m.get("content") for m in turns[1].get("messages", [])]
    assert said == [_GIVE_UP], f"the failed capture said {said!r}"

    stored = lr.get_session(sessionId=session, **on)
    failed = _ticket(stored["interpretations"])
    assert failed["state"] == "Failed", f"GetSession interprets the ticket intent as {failed!r}"
    assert stored["sessionState"]["intent"]["state"] == "Failed", (
        f"GetSession session state is {stored['sessionState']['intent']!r}"
    )

    twin_session = ctx.unique_name("sim2real-lexrt-s-")
    lr.recognize_text(sessionId=twin_session, text="order a ticket", **on)
    answered = lr.recognize_text(sessionId=twin_session, text="window", **on)
    done = answered["sessionState"]["intent"]
    assert done["state"] == "Fulfilled", f"a listed seat should fulfil the intent, got {done!r}"
    twin = _ticket(lr.get_session(sessionId=twin_session, **on)["interpretations"])
    assert (twin["state"], twin["slots"][_SLOT]["value"]["interpretedValue"]) == (
        "Fulfilled", "window"), f"GetSession interprets the twin as {twin!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
