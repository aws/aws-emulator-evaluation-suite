"""analyzer-recommendation-delete-forgets-only-that-run."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "analyzer-recommendation-delete-forgets-only-that-run"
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting one analysis run's recommendations removes that run from Describe and from the
    history, while an earlier run of the same locale stays listed and describable as Available.
    """
    lex = ctx.client("lexv2-models")
    bot_id = _built_bot(ctx, lex)

    kept = _finished_run(ctx, lex, bot_id)
    doomed = _finished_run(ctx, lex, bot_id)
    assert kept != doomed, "two analysis runs were given the same request id"

    report = lex.describe_bot_analyzer_recommendation(botId=bot_id, botAnalyzerRequestId=doomed)
    head = (report["botId"], report["botVersion"], report["localeId"], report["botAnalyzerStatus"])
    assert head == (bot_id, "DRAFT", _LOCALE, "Available"), f"describe answered {head!r}"
    doomed_recs = report["botAnalyzerRecommendationList"]
    assert isinstance(doomed_recs, list) and doomed_recs, (
        f"the run to delete settled Available with no recommendations: {doomed_recs!r}"
    )
    for rec in doomed_recs:
        assert rec["issueLocation"].get("botLocale") == _LOCALE, (
            f"a recommendation points at locale {rec['issueLocation']!r}, expected {_LOCALE!r}"
        )

    kept_recs = lex.describe_bot_analyzer_recommendation(
        botId=bot_id, botAnalyzerRequestId=kept)["botAnalyzerRecommendationList"]
    assert isinstance(kept_recs, list) and kept_recs, (
        f"the run to keep settled Available with no recommendations: {kept_recs!r}"
    )

    both = _history(lex, bot_id)
    assert {kept, doomed} <= set(both), f"history lists {len(both)} run(s), not both new ones"

    gone = lex.delete_bot_analyzer_recommendation(botId=bot_id, botAnalyzerRequestId=doomed)
    gone.pop("ResponseMetadata", None)
    assert gone == {}, f"DeleteBotAnalyzerRecommendation answered a body: {gone!r}"

    got = _refusal(lambda: lex.describe_bot_analyzer_recommendation(
        botId=bot_id, botAnalyzerRequestId=doomed))
    assert got == ("ResourceNotFoundException",
                   "Failed to retrieve resource since it does not exist"), (
        f"describing the deleted run gave {got!r}"
    )

    after = _wait_for(lambda: _history(lex, bot_id), lambda h: doomed not in h,
                      _budget(ctx, 60), "the deleted run leaving the history")
    assert after.get(kept, {}).get("botAnalyzerStatus") == "Available", (
        f"the kept run reads {after.get(kept)!r} after its sibling was deleted"
    )
    still = lex.describe_bot_analyzer_recommendation(botId=bot_id, botAnalyzerRequestId=kept)
    assert still["botAnalyzerStatus"] == "Available", (
        f"the kept run describes as {still['botAnalyzerStatus']!r}"
    )
    assert still["botAnalyzerRecommendationList"] == kept_recs, (
        f"the kept run's recommendations changed: {len(kept_recs)} before the delete, "
        f"{len(still['botAnalyzerRecommendationList'])} after"
    )

    code, message = _refusal(lambda: lex.delete_bot_analyzer_recommendation(
        botId=bot_id, botAnalyzerRequestId=doomed))
    assert code == "ResourceNotFoundException", f"deleting the run twice gave code {code!r}"
    assert doomed in message and "does not exist" in message, (
        f"the second delete's message {message!r} does not name the run as missing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
