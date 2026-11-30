"""recognize-utterance-refuses-an-alias-the-bot-does-not-have."""
from __future__ import annotations

import base64
import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'recognize-utterance-refuses-an-alias-the-bot-does-not-have'
GROUP = 'addressing'
SERVICES = ['lexv2-runtime']

_LOCALE = "en_US"
_INTENT = "BookRoom"
_DONE = "Your room is booked."
_PHRASES = ["book a room", "i need a hotel room", "reserve a room for tonight"]
_TEXT = "text/plain; charset=utf-8"
_ID = re.compile(r"[0-9A-Z]{10}")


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


def _unpack(header):
    """A RecognizeUtterance response header: base64 of gzip of JSON."""
    return json.loads(gzip.decompress(base64.b64decode(header)))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RecognizeUtterance refuses a well-formed alias id the bot does not have, as not found.

    The refused utterance opens no session on the bot's real alias; the same utterance sent there
    is recognized and fulfilled, and GetSession then reports the intent.
    """
    runtime = ctx.client("lexv2-runtime")
    bot_id, alias_id = _serving_bot(ctx)
    for what, value in (("bot id", bot_id), ("alias id", alias_id)):
        assert _ID.fullmatch(value), f"the {what} is {len(value)} chars, expected 10 of [0-9A-Z]"
    stranger = "ZZZZZZZZZZ"
    assert stranger != alias_id, "the bot's own alias id equals the invented one; choose another"
    session = ctx.unique_name("sim2real-lexrt-utt-")

    def utter(alias):
        return runtime.recognize_utterance(
            botId=bot_id, botAliasId=alias, localeId=_LOCALE, sessionId=session,
            requestContentType=_TEXT, responseContentType=_TEXT,
            inputStream=b"i need a hotel room")

    code, message = _refusal(lambda: utter(stranger))
    assert code == "ResourceNotFoundException", (
        f"RecognizeUtterance on an alias the bot lacks answered {code!r}, expected "
        "ResourceNotFoundException"
    )
    assert message.startswith(f"{bot_id}/") and message.endswith(
        " is not a valid BotId/BotAliasId combination."
    ) and stranger in message, (
        f"RecognizeUtterance on an alias the bot lacks said {message!r}, expected "
        "'<bot>/<alias> is not a valid BotId/BotAliasId combination.' naming both ids"
    )
    code, message = _refusal(lambda: runtime.get_session(
        botId=bot_id, botAliasId=alias_id, localeId=_LOCALE, sessionId=session))
    assert code == "ResourceNotFoundException", (
        f"after the refused utterance GetSession answered {code!r}, expected "
        "ResourceNotFoundException: no session"
    )
    assert message.startswith("The session for user ") and message.endswith(
        " exist or has expired."
    ) and session in message, (
        f"after the refused utterance GetSession said {message!r}, expected "
        "'The session for user <session> ... exist or has expired.'"
    )

    accepted = utter(alias_id)
    audio = accepted["audioStream"].read()
    assert audio == b"", f"a text response carried {len(audio)} bytes of audio, expected none"
    state = _unpack(accepted["sessionState"])
    assert (state["intent"]["name"], state["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the utterance on the bot's alias left intent {state['intent']!r}, expected "
        f"{_INTENT!r} Fulfilled"
    )
    said = [m["content"] for m in _unpack(accepted["messages"])]
    assert said == [_DONE], f"the fulfilled utterance said {said!r}, expected {[_DONE]!r}"
    stored = runtime.get_session(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                                 sessionId=session)["sessionState"]["intent"]["name"]
    assert stored == _INTENT, f"GetSession reports intent {stored!r}, expected {_INTENT!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
