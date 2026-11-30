"""code-hook-message-with-an-undefined-content-type-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-message-with-an-undefined-content-type-is-rejected"
GROUP = "code-hook-response"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "TrackParcel"
_ASK = "where is my parcel"

# Fulfillment code: counts the turns it served in a session attribute and answers with the
# message kinds the caller names in the "kind" request attribute.
_FULFILLER = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["served"] = str(int(attrs.get("served", "0")) + 1)
    kind = (event.get("requestAttributes") or {}).get("kind", "")
    if kind == "undefined":
        messages = [{"contentType": "Markdown", "content": "**in transit**"}]
    else:
        messages = [
            {"contentType": "PlainText", "content": "Your parcel is in transit."},
            {"contentType": "SSML", "content": "<speak>Your parcel is in transit.</speak>"},
            {"contentType": "CustomPayload", "content": "{\\"parcel\\": \\"in-transit\\"}"},
            {"contentType": "ImageResponseCard", "imageResponseCard": {
                "title": "Parcel status",
                "buttons": [{"text": "Refresh", "value": "refresh"}]}},
        ]
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": messages,
    }
'''


def _undo(fn, *gone):
    """A cleanup that runs fn() and treats only the resource's own not-found codes as done."""

    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _bound(ctx, cap_s):
    """How long a wait may run: at most cap_s, inside what is left of the check, never below 15 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 20.0))


def _settle(ctx, read, wanted, what, cap_s=240):
    """Poll read() until it lands in wanted; raise naming the last value otherwise."""
    deadline = time.monotonic() + _bound(ctx, cap_s)
    while True:
        seen = read()
        if seen in wanted:
            return seen
        assert seen != "Failed", f"{what} went to 'Failed' instead of {sorted(wanted)}"
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {seen!r}; wanted one of {sorted(wanted)}")
        time.sleep(2)


def _trusting_role(ctx, principal, stem):
    """A tagged role with no permissions that the given service principal may assume."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _while_role_settles(ctx, call, what):
    """Run call(), retrying with backoff while a just-created role is not yet usable."""
    deadline = time.monotonic() + _bound(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was not usable after 10 attempts")


def _fulfiller(ctx):
    """The fulfillment function; its role grants nothing, so it writes no logs."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _trusting_role(ctx, "lambda.amazonaws.com", "lexfn")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("fulfil.py", _FULFILLER)
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="fulfil.handler", Role=role_arn,
        Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_undo(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until it is gone, so the roles it used outlive it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _bound(ctx, 45)
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the bot is still {status!r} after DeleteBot")
        time.sleep(2)


def _draft_alias_id(lm, bot_id):
    """The one alias that serves the DRAFT version, read across every page."""
    ids, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        ids += [a["botAliasId"] for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            return ids


def _wired_bot(ctx):
    """A built bot whose one intent is fulfilled by the check's own function, through DRAFT."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _trusting_role(ctx, "lexv2.amazonaws.com", "lexbot")
    fn_name, fn_arn = _fulfiller(ctx)
    bot_name = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], f"bot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _settle(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    locale = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    _settle(ctx, lambda: lm.describe_bot_locale(**locale)["botLocaleStatus"], {"NotBuilt"},
            "locale")
    lm.create_intent(**locale, intentName=_INTENT,
                     sampleUtterances=[{"utterance": u} for u in (
                         _ASK, "track my parcel", "has my parcel shipped")],
                     fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(**locale)
    _settle(ctx, lambda: lm.describe_bot_locale(**locale)["botLocaleStatus"], {"Built"},
            "locale build", cap_s=420)
    aliases = _draft_alias_id(lm, bot_id)
    assert len(aliases) == 1, f"a new bot has {len(aliases)} DRAFT aliases, expected 1"
    alias_id = aliases[0]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
            {"Available"}, "alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _refusal(fn):
    """(code, message) of the error fn() raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the turn to be refused, but it returned {result!r}")


def _kinds(reply):
    return [m["contentType"] for m in reply.get("messages", [])]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A code hook message whose contentType is not one of the four Lex defines fails the turn.

    Each defined type is relayed to the caller, and the refused turn does not advance the session.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    bot = _wired_bot(ctx)
    session = ctx.unique_name("sim2real-sess-")

    first = lr.recognize_text(**bot, sessionId=session, text=_ASK,
                              requestAttributes={"kind": "defined"})
    assert _kinds(first) == ["PlainText", "SSML", "CustomPayload", "ImageResponseCard"], (
        f"the control turn relayed content types {_kinds(first)!r}, expected the hook's four"
    )
    texts = [m.get("content") for m in first["messages"][:3]]
    assert texts == ["Your parcel is in transit.", "<speak>Your parcel is in transit.</speak>",
                     '{"parcel": "in-transit"}'], f"the control turn relayed contents {texts!r}"
    card = first["messages"][3].get("imageResponseCard", {})
    assert card.get("title") == "Parcel status" and card.get("buttons") == [
        {"text": "Refresh", "value": "refresh"}], f"the control turn relayed card {card!r}"
    assert first["sessionState"]["sessionAttributes"].get("served") == "1", (
        f"after one served turn the attributes are {first['sessionState']['sessionAttributes']!r}"
    )

    got = _refusal(lambda: lr.recognize_text(**bot, sessionId=session, text=_ASK,
                                             requestAttributes={"kind": "undefined"}))
    accepted = "[ImageResponseCard, CustomPayload, PlainText, SSML]"
    assert got == ("DependencyFailedException", (
        "Invalid Lambda Response: Received invalid response from Lambda: Cannot deserialize "
        'value of type `MessageContentType` from String "Markdown": not one of the values '
        f"accepted for Enum class: {accepted} at [Source: UNKNOWN; byte offset: #UNKNOWN]")), (
        f"a hook message of contentType 'Markdown' was answered {got!r}"
    )

    stored = lr.get_session(**bot, sessionId=session)["sessionState"]
    assert stored.get("sessionAttributes", {}).get("served") == "1", (
        f"after the refused turn the stored attributes are {stored.get('sessionAttributes')!r}, "
        f"expected the control turn's served=1"
    )

    again = lr.recognize_text(**bot, sessionId=session, text=_ASK,
                              requestAttributes={"kind": "defined"})
    assert _kinds(again) == ["PlainText", "SSML", "CustomPayload", "ImageResponseCard"], (
        f"the turn after the refusal relayed content types {_kinds(again)!r}"
    )
    assert again["sessionState"]["sessionAttributes"].get("served") == "2", (
        f"the turn after the refusal counted {again['sessionState']['sessionAttributes']!r}, "
        f"expected served=2 because the refused turn stored nothing"
    )
    assert (again["sessionState"]["intent"]["name"],
            again["sessionState"]["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the turn after the refusal ended in intent {again['sessionState'].get('intent')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
