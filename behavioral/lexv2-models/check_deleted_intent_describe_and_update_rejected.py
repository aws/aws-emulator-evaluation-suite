"""deleted-intent-describe-and-update-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-intent-describe-and-update-rejected'
GROUP = 'intent-lifecycle'
SERVICES = ['lexv2-models']

_ID = re.compile(r"[0-9a-zA-Z]{10}")
_LOCALE = "en_US"
_DOOMED = "ReserveStudyRoom"
_KEPT = "RenewLoan"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _bot_state(lex, bot_id: str) -> str:
    try:
        return lex.describe_bot(botId=bot_id)["botStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "gone"
        raise


def _remove_bot(lex, bot_id: str, budget_s: float) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    if _bot_state(lex, bot_id) == "gone":
        return
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _wait(lambda: _bot_state(lex, bot_id), lambda s: s == "gone", "bot deletion", budget_s)


def _create_bot(lex, **request):
    """CreateBot, retried while IAM has not yet made the new role visible to Lex."""
    for attempt in range(8):
        try:
            return lex.create_bot(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _intent_names(lex, bot_id: str) -> list[str]:
    names, token = [], None
    while True:
        page = lex.list_intents(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                                **({"nextToken": token} if token else {}))
        names.extend(s["intentName"] for s in page["intentSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    return sorted(names)


def _add_intent(lex, bot_id: str, name: str, phrase: str) -> str:
    intent_id = lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=name,
        sampleUtterances=[{"utterance": phrase}],
    )["intentId"]
    assert _ID.fullmatch(intent_id), f"CreateIntent returned an intent id of {len(intent_id)} chars"
    return intent_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A deleted draft intent is refused by DescribeIntent and UpdateIntent as not found, drops out of
    ListIntents while its sibling stays, and its name is free for a new intent with a new id.

    Reference: https://docs.aws.amazon.com/lexv2/latest/APIReference/API_DeleteIntent.html
    """
    lex = ctx.client("lexv2-models")
    iam = ctx.client("iam")
    left = ctx.time_left()
    budget = 180.0 if left is None else max(60.0, min(180.0, left / 4))

    role = ctx.unique_name("sim2real-behav-lexint-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Service": "lexv2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    bot_id = _create_bot(
        lex, botName=ctx.unique_name("sim2real-behav-lexint-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    assert _ID.fullmatch(bot_id), f"CreateBot returned a bot id of {len(bot_id)} chars"
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lex, b, budget))
    _wait(lambda: _bot_state(lex, bot_id), lambda s: s == "Available", "the new bot", budget)

    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _wait(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE),
          lambda r: r["botLocaleStatus"] == "NotBuilt", "the new locale", budget)

    doomed = _add_intent(lex, bot_id, _DOOMED, "book a quiet study room")
    kept = _add_intent(lex, bot_id, _KEPT, "renew the books I borrowed")
    before = lex.describe_intent(intentId=doomed, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert before["intentName"] == _DOOMED, f"the intent described as {before['intentName']!r} before deletion"

    revision = {"intentId": doomed, "intentName": _DOOMED, "botId": bot_id, "botVersion": "DRAFT",
                "localeId": _LOCALE, "sampleUtterances": [{"utterance": "reserve a group study room"}]}
    live = lex.update_intent(**revision)
    assert (live["intentId"], live["intentName"]) == (doomed, _DOOMED), (
        "UpdateIntent on the live intent answered for a different intent"
    )
    revised = lex.describe_intent(intentId=doomed, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert revised["sampleUtterances"] == revision["sampleUtterances"], (
        f"the live intent serves utterances {revised['sampleUtterances']!r} after UpdateIntent"
    )

    lex.delete_intent(intentId=doomed, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)

    described = _refusal(lambda: lex.describe_intent(
        intentId=doomed, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE))
    assert described == ("ResourceNotFoundException",
                         "Failed to retrieve resource since it does not exist"), f"DescribeIntent on the deleted intent gave {described!r}"

    updated = _refusal(lambda: lex.update_intent(**revision))
    assert updated == ("PreconditionFailedException",
                       "Failed to retrieve resource since it does not exist"), f"UpdateIntent on the deleted intent gave {updated!r}"

    names = _wait(lambda: _intent_names(lex, bot_id), lambda n: _DOOMED not in n,
                  "ListIntents after the delete", budget)
    assert names == sorted([_KEPT, "FallbackIntent"]), f"ListIntents served {names!r} after the delete"
    sibling = lex.describe_intent(intentId=kept, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert sibling["intentName"] == _KEPT, f"the sibling intent now describes as {sibling['intentName']!r}"

    reborn = _add_intent(lex, bot_id, _DOOMED, "book a quiet study room")
    assert reborn != doomed, "the recreated intent reused the deleted intent's id"
    again = lex.describe_intent(intentId=reborn, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert again["intentName"] == _DOOMED, f"the recreated intent describes as {again['intentName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
