"""recognize-text-refuses-session-state-naming-an-undefined-intent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'recognize-text-refuses-session-state-naming-an-undefined-intent'
GROUP = 'validation'
SERVICES = ['lexv2-runtime']

_LOCALE = "en_US"
_INTENT = "BookRoom"
_DONE = "Your room is booked."
_PHRASES = ["book a room", "i need a hotel room", "reserve a room for tonight"]
_UNDEFINED = "CancelRoom"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted but should have been refused: {result!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _poll(read, done, what, budget_s=240.0):
    """Read until ``done(value)``; a 'Failed' status or the budget running out fails the check."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    value = None
    while time.monotonic() < deadline:
        value = read()
        if done(value):
            return value
        assert value != "Failed", f"{what} ended in status 'Failed'"
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)
    raise AssertionError(f"{what} still at {value!r} after {budget_s:.0f}s")


def _bot_gone(models, bot_id):
    """Delete the bot and wait until DescribeBot no longer finds it, so its role outlives it."""
    try:
        models.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def status():
        try:
            return models.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise
    _poll(status, lambda s: s is None, f"deletion of bot {bot_id}", budget_s=45.0)


def _serving_bot(ctx):
    """A built en_US bot with one slotless intent that closes at once; returns (bot, alias)."""
    iam = ctx.client("iam")
    models = ctx.client("lexv2-models")
    role = ctx.unique_name("sim2real-lexrt-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_name = ctx.unique_name("sim2real-lexrt-")
    bot_id = None
    pause = 1.0
    for attempt in range(10):
        try:
            bot_id = models.create_bot(
                botName=bot_name, roleArn=role_arn, dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lex yet.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    ctx.on_cleanup(lambda b=bot_id: _bot_gone(models, b))
    _poll(lambda: models.describe_bot(botId=bot_id)["botStatus"],
          lambda s: s == "Available", f"bot {bot_id}")

    models.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                             nluIntentConfidenceThreshold=0.40)
    locale = lambda: models.describe_bot_locale(  # noqa: E731
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"]
    _poll(locale, lambda s: s == "NotBuilt", f"locale {_LOCALE}")
    models.create_intent(
        intentName=_INTENT, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        sampleUtterances=[{"utterance": p} for p in _PHRASES],
        intentClosingSetting={"closingResponse": {"messageGroups": [
            {"message": {"plainTextMessage": {"value": _DONE}}}]}})
    models.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _poll(locale, lambda s: s == "Built", f"build of locale {_LOCALE}", budget_s=420.0)

    aliases, token = [], None
    while True:
        page = models.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += [a["botAliasId"] for a in page["botAliasSummaries"]
                    if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"bot has {len(aliases)} DRAFT aliases, expected 1: {aliases!r}"
    return bot_id, aliases[0]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RecognizeText refuses a delegated sessionState naming an intent the locale does not define.

    The refused turn opens no session; the same turn naming the defined intent is accepted and
    fulfils it, and GetSession then reports that intent.
    """
    runtime = ctx.client("lexv2-runtime")
    bot_id, alias_id = _serving_bot(ctx)
    session = ctx.unique_name("sim2real-lexrt-turn-")
    target = dict(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE, sessionId=session)

    def turn(intent):
        return runtime.recognize_text(
            text="book a room", sessionState={"dialogAction": {"type": "Delegate"},
                                         "intent": {"name": intent}}, **target)

    refused = _refusal(lambda: turn(_UNDEFINED))
    assert refused == (
        "ValidationException",
        f"Invalid Request: The intent name {_UNDEFINED} isn't valid. Provide a valid intent and "
        "try the request again.",
    ), (
        f"a sessionState naming undefined intent {_UNDEFINED!r} answered {refused!r}"
    )
    code, message = _refusal(lambda: runtime.get_session(**target))
    assert code == "ResourceNotFoundException", (
        f"after the refused turn GetSession answered {code!r}, expected "
        "ResourceNotFoundException: no session"
    )
    assert message.startswith("The session for user ") and message.endswith(
        " exist or has expired."
    ) and session in message, (
        f"after the refused turn GetSession said {message!r}, expected "
        "'The session for user <session> ... exist or has expired.'"
    )

    accepted = turn(_INTENT)
    state = accepted["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the turn naming {_INTENT!r} left intent {state['intent']!r}, expected it Fulfilled"
    )
    assert [m["content"] for m in accepted["messages"]] == [_DONE], (
        f"the fulfilled turn returned messages {accepted['messages']!r}, expected {_DONE!r}"
    )
    stored = runtime.get_session(**target)["sessionState"]["intent"]["name"]
    assert stored == _INTENT, f"GetSession reports intent {stored!r}, expected {_INTENT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
