"""stop-bot-analyzer-rejects-finished-analysis."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-bot-analyzer-rejects-finished-analysis"
GROUP = "bot-analyzer"
SERVICES = ["lexv2-models"]

_LOCALE = "en_US"
_UUID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_SETTLED = ("Available", "Failed", "Stopped")
_LEX_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lexv2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _budget(ctx, cap: float) -> float:
    """Seconds a wait may take: at most ``cap``, never past the check's remaining time."""
    return max(30.0, min(cap, ctx.time_left() - 90.0))


def _wait_for(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _history(lex, bot_id: str) -> dict:
    """Every analysis run of the DRAFT en_US locale, keyed by request id."""
    runs, token = {}, None
    while True:
        kwargs = {"botId": bot_id, "localeId": _LOCALE, "botVersion": "DRAFT"}
        if token:
            kwargs["nextToken"] = token
        page = lex.list_bot_analyzer_history(**kwargs)
        for entry in page["botAnalyzerHistoryList"]:
            runs[entry["botAnalyzerRequestId"]] = entry
        token = page.get("nextToken")
        if not token:
            return runs


def _drop_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until it is gone, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"bot still present {budget_s:.0f}s after DeleteBot")
        time.sleep(2)


def _built_bot(ctx, lex) -> str:
    """A bot with a built DRAFT en_US locale holding two intents, all owned by this check."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-behav-lexan-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_LEX_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))

    bot_id = None
    for attempt in range(8):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-behav-lexan-"),
                roleArn=role_arn,
                dataPrivacy={"childDirected": False},
                idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            # A new role reaches lexv2 only after IAM propagates it; no read reports that.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lex, b, 120))
    _wait_for(lambda: lex.describe_bot(botId=bot_id)["botStatus"],
              lambda s: s != "Creating", _budget(ctx, 120), "bot leaving Creating")

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _wait_for(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                              localeId=_LOCALE)["botLocaleStatus"],
              lambda s: s != "Creating", _budget(ctx, 120), "locale leaving Creating")
    for name, lines in (
        ("ReportLostCard", ["my card is lost", "I lost my debit card", "report a stolen card"]),
        ("OpenAccount", ["open a new account", "I want to start a savings account"]),
    ):
        lex.create_intent(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=name,
                          sampleUtterances=[{"utterance": u} for u in lines])
    lex.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _wait_for(
        lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                        localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s in ("Built", "Failed", "NotBuilt"), _budget(ctx, 300), "locale build")
    assert built == "Built", f"locale build settled at {built!r}, expected 'Built'"
    return bot_id


def _finished_run(ctx, lex, bot_id: str) -> str:
    """Start one analysis, check its start answer, and wait for it to settle Available."""
    started = lex.start_bot_analyzer(botId=bot_id, analysisScope="BotLocale",
                                     localeId=_LOCALE, botVersion="DRAFT")
    rid = started["botAnalyzerRequestId"]
    echoed = (started["botId"], started["botVersion"], started["localeId"])
    assert echoed == (bot_id, "DRAFT", _LOCALE), f"start echoed {echoed!r}"
    assert _UUID.match(rid), f"request id {rid!r} is not a lowercase UUID"
    assert started["botAnalyzerStatus"] in ("Processing", "Available"), (
        f"a just-started analysis reported {started['botAnalyzerStatus']!r}"
    )
    settled = _wait_for(lambda: _history(lex, bot_id).get(rid, {}).get("botAnalyzerStatus"),
                        lambda s: s in _SETTLED, _budget(ctx, 300), "analysis settling")
    assert settled == "Available", f"analysis settled at {settled!r}, expected 'Available'"
    return rid


def _stop_while_processing(lex, bot_id: str) -> tuple[str, dict]:
    """Start runs until one is stopped while still processing; a run that finished before its
    stop arrived is refused naming Available and is not the case under test."""
    finished = "Can only stop analysis that is currently processing. Current status: Available"
    for _ in range(3):
        started = lex.start_bot_analyzer(botId=bot_id, analysisScope="BotLocale",
                                         localeId=_LOCALE, botVersion="DRAFT")
        status = started["botAnalyzerStatus"]
        assert status in ("Processing", "Available"), (
            f"a just-started analysis reported {status!r}, expected Processing or Available"
        )
        if status != "Processing":
            continue
        rid = started["botAnalyzerRequestId"]
        try:
            return rid, lex.stop_bot_analyzer(botId=bot_id, botAnalyzerRequestId=rid)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != ("ValidationException", finished):
                raise
    raise AssertionError("no analysis run was still processing when its stop arrived, in 3 runs")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StopBotAnalyzer on a run that already settled Available is refused naming that status and
    leaves its recommendations in place, while a stop sent to a processing run is accepted.
    """
    lex = ctx.client("lexv2-models")
    bot_id = _built_bot(ctx, lex)

    done = _finished_run(ctx, lex, bot_id)
    before = lex.describe_bot_analyzer_recommendation(botId=bot_id, botAnalyzerRequestId=done)
    kept = before["botAnalyzerRecommendationList"]
    assert isinstance(kept, list) and kept, (
        f"a run settled Available carries no recommendations: {kept!r}"
    )

    got = _refusal(lambda: lex.stop_bot_analyzer(botId=bot_id, botAnalyzerRequestId=done))
    assert got == ("ValidationException",
                   "Can only stop analysis that is currently processing. Current status: Available"), (
        f"stopping a finished run gave {got!r}"
    )

    after = lex.describe_bot_analyzer_recommendation(botId=bot_id, botAnalyzerRequestId=done)
    assert after["botAnalyzerStatus"] == "Available", (
        f"the refused stop moved the run to {after['botAnalyzerStatus']!r}"
    )
    assert after["botAnalyzerRecommendationList"] == kept, (
        f"the refused stop changed the recommendations: {len(kept)} before, "
        f"{len(after['botAnalyzerRecommendationList'])} after"
    )

    live, accepted = _stop_while_processing(lex, bot_id)
    assert accepted["botAnalyzerStatus"] in ("Stopping", "Stopped"), (
        f"a stop of a processing run reported {accepted['botAnalyzerStatus']!r}"
    )
    settled = _wait_for(lambda: _history(lex, bot_id).get(live, {}).get("botAnalyzerStatus"),
                        lambda s: s in _SETTLED, _budget(ctx, 300), "stopped run settling")
    assert settled == "Stopped", f"the accepted stop settled at {settled!r}, expected 'Stopped'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
