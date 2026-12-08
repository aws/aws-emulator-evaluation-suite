"""start-bot-analyzer-rejects-locale-the-bot-lacks."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'start-bot-analyzer-rejects-locale-the-bot-lacks'
GROUP = 'bot-analyzer'
SERVICES = ['lexv2-models']

_HELD = "en_US"
_ABSENT = "en_GB"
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


def _settles(field: str, want: str, *failed: str):
    """A poll predicate: true once ``field`` reads ``want``; a ``failed`` value raises at once."""

    def check(r) -> bool:
        if r[field] in failed:
            raise AssertionError(f"{field} reached {r[field]!r}, not {want!r}: "
                                 f"{r.get('failureReasons')!r}")
        return r[field] == want

    return check


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what: str):
    """Read until ``done(result)`` holds, within the check's remaining time."""
    left = ctx.time_left()
    budget = max(60.0, (left - 90) if left else 900)
    deadline = time.monotonic() + budget
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget:.0f}s; last read {seen!r}")
        time.sleep(2)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; raises if ``fn`` succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {out!r}")


def _drop_bot(lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    for _ in range(60):
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still described after its delete")


def _new_bot(lex, name: str, role_arn: str) -> str:
    """CreateBot, retried while a just-created role is not yet usable by Lex."""
    for attempt in range(8):
        try:
            return lex.create_bot(
                botName=name,
                roleArn=role_arn,
                dataPrivacy={"childDirected": True},
                idleSessionTTLInSeconds=120,
                botTags={"sim2real": CHECK},
            )["botId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("CreateBot never accepted the role")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Analyzing a locale the bot does not have is refused and leaves no analysis behind it,
    while the same request for the bot's built locale is accepted and completes.
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-behav-lexnoloc-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    bot_id = _new_bot(lex, ctx.unique_name("sim2real-behav-lexnoloc-"), role_arn)
    ctx.on_cleanup(_teardown(lambda b=bot_id: _drop_bot(lex, b), "ResourceNotFoundException"))
    _until(ctx, lambda: lex.describe_bot(botId=bot_id), lambda r: r["botStatus"] == "Available",
           "bot Available")

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_HELD,
                          nluIntentConfidenceThreshold=0.5)
    _until(ctx, lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_HELD),
           _settles("botLocaleStatus", "NotBuilt", "Failed"), "locale created")
    lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_HELD, intentName="OrderCoffee",
        sampleUtterances=[{"utterance": u} for u in
                          ("I want a coffee", "order a latte", "get me an espresso please")],
    )
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_HELD)
    built = _until(
        ctx, lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_HELD),
        _settles("botLocaleStatus", "Built", "Failed"), "locale built")
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}")

    refusal = _refused(lambda: lex.start_bot_analyzer(
        botId=bot_id, analysisScope="BotLocale", localeId=_ABSENT, botVersion="DRAFT"))
    assert refusal == ("ResourceNotFoundException", f"Failed to retrieve resource with name Locale ID {_ABSENT} since it does not exist"), (
        f"analyzing locale {_ABSENT}, which the bot lacks, answered {refusal!r}")
    locales = {s["localeId"] for s in lex.list_bot_locales(
        botId=bot_id, botVersion="DRAFT")["botLocaleSummaries"]}
    assert locales == {_HELD}, f"after the refusal the bot holds locales {sorted(locales)!r}"
    before = lex.list_bot_analyzer_history(botId=bot_id, localeId=_HELD, botVersion="DRAFT")
    assert before["botAnalyzerHistoryList"] == [], (
        f"the refused request left {len(before['botAnalyzerHistoryList'])} analyses on the bot")

    accepted = lex.start_bot_analyzer(botId=bot_id, analysisScope="BotLocale",
                                      localeId=_HELD, botVersion="DRAFT")
    request_id = accepted["botAnalyzerRequestId"]
    ctx.on_cleanup(_teardown(
        lambda r=request_id: lex.delete_bot_analyzer_recommendation(
            botId=bot_id, botAnalyzerRequestId=r),
        "ResourceNotFoundException"))
    assert accepted["localeId"] == _HELD, f"the accepted analysis names {accepted['localeId']!r}"
    final = _until(
        ctx,
        lambda: lex.describe_bot_analyzer_recommendation(botId=bot_id,
                                                         botAnalyzerRequestId=request_id),
        _settles("botAnalyzerStatus", "Available", "Failed", "Stopped"),
        "analysis finished",
    )
    assert final["botAnalyzerStatus"] == "Available", (
        f"the analysis of the bot's own locale ended {final['botAnalyzerStatus']!r}")
    held = lex.list_bot_analyzer_history(botId=bot_id, localeId=_HELD, botVersion="DRAFT")
    ids = [h["botAnalyzerRequestId"] for h in held["botAnalyzerHistoryList"]]
    assert ids == [request_id], f"{_HELD} history holds {len(ids)} analyses, expected this one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
