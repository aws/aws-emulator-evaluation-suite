"""create-intent-settings-read-back-by-describe-and-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-intent-settings-read-back-by-describe-and-list"
GROUP = "intents"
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
    role = ctx.unique_name("sim2real-lexint-")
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


def _drop_intent(lex, where, intent_id) -> None:
    """Delete this check's intent; only its not-found code means it is already gone."""
    try:
        lex.delete_intent(**where, intentId=intent_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _bot_with_locale(ctx, lex) -> str:
    """A bot of this check's own with an en_US DRAFT locale that has settled at NotBuilt."""
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-lexint-bot-"),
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


def _say(text: str) -> list:
    return [{"message": {"plainTextMessage": {"value": text}}}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An intent created with contexts, code-hook switches, confirmation and closing responses serves
    each member back through DescribeIntent and lists beside the locale's fallback intent.
    """
    lex = ctx.client("lexv2-models")
    bot_id = _bot_with_locale(ctx, lex)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE_ID}

    spec = {
        "intentName": "BookTable",
        "intentDisplayName": "Book a table",
        "description": "Reserves a table for dinner",
        "sampleUtterances": [{"utterance": "book a table"}, {"utterance": "reserve dinner for tonight"}],
        "dialogCodeHook": {"enabled": False},
        "fulfillmentCodeHook": {"enabled": False},
        "inputContexts": [{"name": "GuestKnown"}],
        "outputContexts": [{"name": "TableBooked", "timeToLiveInSeconds": 90, "turnsToLive": 4}],
        "intentConfirmationSetting": {
            "promptSpecification": {
                "messageGroups": _say("Shall I book it?"),
                "maxRetries": 1,
                "allowInterrupt": True,
            },
            "declinationResponse": {"messageGroups": _say("No booking made."), "allowInterrupt": False},
            "active": True,
        },
        "intentClosingSetting": {
            "closingResponse": {"messageGroups": _say("Your table is booked."), "allowInterrupt": True},
            "active": True,
        },
    }
    created = lex.create_intent(**where, **spec)
    intent_id = created["intentId"]
    ctx.on_cleanup(lambda: _drop_intent(lex, where, intent_id))
    assert len(intent_id) == 10 and intent_id.isalnum(), f"CreateIntent returned intentId {intent_id!r}"

    got = lex.describe_intent(**where, intentId=intent_id)
    assert got["intentId"] == intent_id, "DescribeIntent answered another intent id"
    drift = _subset_mismatch({**spec, **where}, got)
    assert drift == [], f"DescribeIntent differs from what CreateIntent set: {drift}"

    summaries = []
    token = None
    while True:
        page = lex.list_intents(**where, **({"nextToken": token} if token else {}))
        summaries += page["intentSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    listed = sorted((s["intentName"], s.get("parentIntentSignature")) for s in summaries)
    assert listed == [("BookTable", None), ("FallbackIntent", "AMAZON.FallbackIntent")], (
        f"ListIntents gave {listed!r}"
    )
    row = next(s for s in summaries if s["intentName"] == "BookTable")
    assert row["intentId"] == intent_id and row["description"] == spec["description"], (
        f"ListIntents row for BookTable: {row!r}"
    )
    assert row["inputContexts"] == spec["inputContexts"], f"listed inputContexts {row.get('inputContexts')!r}"
    assert row["outputContexts"] == spec["outputContexts"], f"listed outputContexts {row.get('outputContexts')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
