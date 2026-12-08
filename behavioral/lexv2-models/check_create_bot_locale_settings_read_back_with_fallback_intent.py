"""create-bot-locale-settings-read-back-with-fallback-intent."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bot-locale-settings-read-back-with-fallback-intent"
GROUP = "bot-locale"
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
_LOCALE_ID = "en_GB"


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
    role = ctx.unique_name("sim2real-lexloc-")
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new bot locale serves back every setting it was created with once it settles at NotBuilt,
    lists under the bot, and comes with exactly one intent: the built-in fallback intent.
    """
    lex = ctx.client("lexv2-models")
    role_arn = _bot_role(ctx)

    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexloc-bot-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=420,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda: _drop_bot(lex, bot_id))
    assert len(bot_id) == 10 and bot_id.isalnum(), f"CreateBot returned botId {bot_id!r}"
    bot = _poll(lambda: lex.describe_bot(botId=bot_id), lambda b: b["botStatus"] != "Creating",
                "the bot")
    assert bot["botStatus"] == "Available", f"bot settled at {bot['botStatus']!r}"

    settings = {
        "description": "Locale for British English callers",
        "nluIntentConfidenceThreshold": 0.55,
        "voiceSettings": {"voiceId": "Amy", "engine": "neural"},
        "speechDetectionSensitivity": "HighNoiseTolerance",
    }
    created = lex.create_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE_ID, **settings
    )
    assert created["botLocaleStatus"] in ("Creating", "NotBuilt"), (
        f"CreateBotLocale answered status {created['botLocaleStatus']!r}"
    )
    assert created["localeId"] == _LOCALE_ID and created["botVersion"] == "DRAFT", (
        f"CreateBotLocale echoed locale {created['localeId']!r} version {created['botVersion']!r}"
    )

    described = _poll(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE_ID),
        lambda d: d["botLocaleStatus"] != "Creating",
        "the locale",
    )
    assert described["botLocaleStatus"] == "NotBuilt", (
        f"a locale with no custom intents settled at {described['botLocaleStatus']!r}, "
        "expected 'NotBuilt'"
    )
    assert described["botId"] == bot_id, "DescribeBotLocale named another bot"
    assert described["localeName"] == "English (GB)", (
        f"localeName for {_LOCALE_ID} was {described['localeName']!r}"
    )
    drift = _subset_mismatch(settings, described)
    assert drift == [], f"DescribeBotLocale differs from what CreateBotLocale set: {drift}"

    listed = []
    token = None
    while True:
        page = lex.list_bot_locales(
            botId=bot_id, botVersion="DRAFT", **({"nextToken": token} if token else {})
        )
        listed += page["botLocaleSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    mine = [s for s in listed if s["localeId"] == _LOCALE_ID]
    assert len(mine) == 1, f"ListBotLocales showed {len(mine)} rows for {_LOCALE_ID}: {listed!r}"
    assert mine[0]["description"] == settings["description"], (
        f"ListBotLocales description {mine[0].get('description')!r}"
    )

    intents = []
    token = None
    while True:
        page = lex.list_intents(
            botId=bot_id, botVersion="DRAFT", localeId=_LOCALE_ID,
            **({"nextToken": token} if token else {}),
        )
        intents += page["intentSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    shapes = [(i["intentName"], i.get("parentIntentSignature")) for i in intents]
    assert shapes == [("FallbackIntent", "AMAZON.FallbackIntent")], (
        f"a new locale should hold only the built-in fallback intent; ListIntents gave {shapes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
