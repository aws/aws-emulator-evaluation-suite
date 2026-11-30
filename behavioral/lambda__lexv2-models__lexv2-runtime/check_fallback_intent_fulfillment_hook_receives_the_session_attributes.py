"""fallback-intent-fulfillment-hook-receives-the-session-attributes."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fallback-intent-fulfillment-hook-receives-the-session-attributes"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_CUSTOM = "CheckBalance"
_CUSTOM_PHRASES = ["check my balance", "what is my balance", "show my account balance"]
_UNMATCHED = "purple giraffes juggle violins"

# The function answers with what Lex handed it: the invocation source, the intent name and the
# session attribute "ticket"; it also marks the session so the caller sees which turn it served.
_SOURCE = """
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    name = state["intent"]["name"]
    reply = "|".join([event["invocationSource"], name, attrs.get("ticket", "<none>")])
    attrs["servedBy"] = name
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": name, "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText", "content": reply}],
    }
"""


def _gone_ok(delete, *missing):
    """Run delete(); only the resource's own not-found codes are swallowed."""

    def go():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _cap(ctx, wanted):
    """A wait bound that never outlives the check's own budget."""
    left = ctx.time_left()
    return wanted if left is None else max(15.0, min(wanted, left - 40.0))


def _until(ctx, read, accept, what, wanted_s):
    """Read until the value is in accept; a Failed status or the deadline raises."""
    limit = time.monotonic() + _cap(ctx, wanted_s)
    while True:
        value = read()
        if value in accept:
            return value
        assert value != "Failed", f"{what} went to Failed"
        if time.monotonic() > limit:
            raise AssertionError(f"{what} is {value!r}, never reached {sorted(accept)}")
        time.sleep(2)


def _service_role(ctx, principal, label):
    """A tagged role only the given service may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return arn


def _while_role_settles(call, what):
    """Retry call() while IAM has not yet propagated a new role (10 tries, backing off)."""
    pause, detail = 1.0, ""
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "InvalidParameterValueException",
                "ValidationException",
            ):
                raise
            detail = exc.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was still refused: {detail!r}")


def _function(ctx):
    """The code hook; its role grants nothing, so it writes no log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "lexfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("fallback_hook.py", _SOURCE)
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    arn = _while_role_settles(
        lambda: lam.create_function(
            FunctionName=name,
            Runtime="python3.13",
            Handler="fallback_hook.handler",
            Role=role,
            Code={"ZipFile": blob.getvalue()},
            Timeout=10,
            MemorySize=128,
            Tags={"sim2real": CHECK},
        )["FunctionArn"],
        f"CreateFunction {name}",
    )
    ctx.on_cleanup(
        _gone_ok(lambda n=name: lam.delete_function(FunctionName=n), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """DeleteBot, then wait for it to be gone so the role it uses is deleted after it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    limit = time.monotonic() + 50
    while time.monotonic() < limit:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described 50s after DeleteBot")


def _draft_alias(lm, bot_id):
    """The one alias Lex creates on the DRAFT version, read through ListBotAliases."""
    found, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        found += [
            a["botAliasId"] for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"
        ]
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A fallback intent whose fulfillment code hook is enabled is fulfilled by the alias's function,
    which receives the session's attributes on that turn and on a later one that sends none.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/built-in-intent-fallback.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    lam = ctx.client("lambda")

    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "lexbot")
    fn_name, fn_arn = _function(ctx)
    bot_id = _while_role_settles(
        lambda: lm.create_bot(
            botName=ctx.unique_name("sim2real-xsvc-fallback-"),
            roleArn=bot_role,
            dataPrivacy={"childDirected": False},
            idleSessionTTLInSeconds=300,
            botTags={"sim2real": CHECK},
        )["botId"],
        "CreateBot",
    )
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot", 120)

    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
    _until(
        ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"], {"NotBuilt"}, "locale", 120
    )
    lm.create_intent(
        **where, intentName=_CUSTOM, sampleUtterances=[{"utterance": u} for u in _CUSTOM_PHRASES]
    )

    fallback, token = [], None
    while True:
        page = lm.list_intents(**where, **({"nextToken": token} if token else {}))
        fallback += [
            i
            for i in page["intentSummaries"]
            if i.get("parentIntentSignature") == "AMAZON.FallbackIntent"
        ]
        token = page.get("nextToken")
        if not token:
            break
    assert len(fallback) == 1, f"the new locale lists {len(fallback)} fallback intents, wanted 1"
    lm.update_intent(
        **where,
        intentId=fallback[0]["intentId"],
        intentName=fallback[0]["intentName"],
        parentIntentSignature="AMAZON.FallbackIntent",
        fulfillmentCodeHook={"enabled": True},
    )
    lm.build_bot_locale(**where)
    _until(
        ctx,
        lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
        {"Built"},
        "locale build",
        300,
    )

    aliases = _draft_alias(lm, bot_id)
    assert len(aliases) == 1, f"the bot has {len(aliases)} DRAFT aliases, wanted 1"
    alias_id = aliases[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    # Only this bot alias may invoke the function.
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="lex-alias-invoke",
        Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lm.update_bot_alias(
        botId=bot_id,
        botAliasId=alias_id,
        botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={
            _LOCALE: {
                "enabled": True,
                "codeHookSpecification": {
                    "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}
                },
            }
        },
    )
    _until(
        ctx,
        lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
        {"Available"},
        "alias",
        120,
    )

    runtime = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("s-")
    ticket = ctx.unique_name("t")

    first = lr.recognize_text(
        **runtime,
        sessionId=session,
        text=_UNMATCHED,
        sessionState={"sessionAttributes": {"ticket": ticket}},
    )
    intent = first["sessionState"]["intent"]
    assert (intent["name"], intent["state"]) == ("FallbackIntent", "Fulfilled"), (
        f"an unmatched utterance ended in intent {intent!r}, expected FallbackIntent Fulfilled"
    )
    said = [m.get("content") for m in first.get("messages", [])]
    assert said == [f"FulfillmentCodeHook|FallbackIntent|{ticket}"], (
        f"the fallback turn answered {said!r}, expected the function's reply naming the "
        f"fulfillment source, FallbackIntent and the session's ticket"
    )
    assert first["sessionState"]["sessionAttributes"] == {
        "ticket": ticket,
        "servedBy": "FallbackIntent",
    }, f"after the fallback turn the attributes are {first['sessionState']['sessionAttributes']!r}"

    # A matched intent with no fulfillment hook is not handed to the function.
    matched = lr.recognize_text(**runtime, sessionId=session, text=_CUSTOM_PHRASES[0])
    m_intent = matched["sessionState"]["intent"]
    assert (m_intent["name"], m_intent["state"]) == (_CUSTOM, "ReadyForFulfillment"), (
        f"the matched utterance ended in intent {m_intent!r}, expected {_CUSTOM} "
        f"ReadyForFulfillment"
    )
    m_said = [m.get("content") for m in matched.get("messages", [])]
    assert not any("FulfillmentCodeHook|" in (s or "") for s in m_said), (
        f"an intent without a fulfillment hook was answered by the function: {m_said!r}"
    )

    # The later fallback turn sends no session state: the ticket comes from the stored session.
    later = lr.recognize_text(**runtime, sessionId=session, text="orange clouds whistle loudly")
    l_said = [m.get("content") for m in later.get("messages", [])]
    assert l_said == [f"FulfillmentCodeHook|FallbackIntent|{ticket}"], (
        f"the second fallback turn answered {l_said!r}, expected the stored ticket again"
    )
    stored = lr.get_session(**runtime, sessionId=session)["sessionState"]
    assert stored["sessionAttributes"] == {"ticket": ticket, "servedBy": "FallbackIntent"}, (
        f"GetSession reads attributes {stored['sessionAttributes']!r}, expected the ticket and "
        f"the function's servedBy mark"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
