"""put-session-rejects-a-locale-the-bot-does-not-define."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-session-rejects-a-locale-the-bot-does-not-define"
GROUP = "sessions"
SERVICES = ["lexv2-runtime"]

_LOCALE = "en_US"
_TEXT = "text/plain; charset=utf-8"


def _refusal(call):
    """The (code, message) of the ClientError call() raises; a success is itself a failure."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(out)!r}")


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


_INTENT = "TrackParcel"
_ABSENT_LOCALE = "en_GB"
_GREETING = "What can I track for you?"


def _define(lm, bot_id):
    """One slotless intent; the bot defines no locale but en_US."""
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_intent(intentName=_INTENT,
                     sampleUtterances=[{"utterance": u} for u in (
                         "where is my parcel", "track my package", "has my order shipped")],
                     intentClosingSetting={"closingResponse": _message("It ships today.")},
                     **where)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """PutSession refuses a locale the bot does not define and stores no session for it.

    The identical call on the bot's own locale is accepted and reads back through GetSession.
    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_runtime_PutSession.html
    """
    lr = ctx.client("lexv2-runtime")
    bot_id, alias_id = _serving_bot(ctx, _define)
    session = ctx.unique_name("sim2real-lexrt-s-")
    marker = ctx.unique_name("m-")
    state = {"dialogAction": {"type": "ElicitIntent"}, "sessionAttributes": {"marker": marker}}

    def put(locale):
        return lr.put_session(botId=bot_id, botAliasId=alias_id, localeId=locale,
                              sessionId=session, sessionState=state,
                              messages=[{"contentType": "PlainText", "content": _GREETING}])

    def read(locale):
        return lr.get_session(botId=bot_id, botAliasId=alias_id, localeId=locale,
                              sessionId=session)

    got = _refusal(lambda: put(_ABSENT_LOCALE))
    assert got == ("ResourceNotFoundException",
                   "The provided BotId/BotLocale combination is not valid. Please update the "
                   "BotId/BotLocale combination and retry your request."), (
        f"PutSession on undefined locale {_ABSENT_LOCALE} answered {got!r}"
    )
    for locale in (_ABSENT_LOCALE, _LOCALE):
        code, text = _refusal(lambda loc=locale: read(loc))
        assert code == "ResourceNotFoundException", (
            f"after the refusal GetSession on {locale} answered code {code!r}"
        )
        assert (text.startswith("The session for user ")
                and text.endswith(" doesn’t exist or has expired.")
                and session in text), (
            f"after the refusal GetSession on {locale} said {text!r}, expected the "
            "missing-session sentence naming the session id"
        )

    accepted = put(_LOCALE)
    assert accepted["sessionId"] == session, f"PutSession echoed session {accepted['sessionId']!r}"
    stored = read(_LOCALE)["sessionState"]
    assert stored.get("sessionAttributes") == {"marker": marker}, (
        f"the accepted session reads back attributes {stored.get('sessionAttributes')!r}"
    )
    assert stored["dialogAction"]["type"] == "ElicitIntent", (
        f"the accepted session reads back {stored['dialogAction']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
