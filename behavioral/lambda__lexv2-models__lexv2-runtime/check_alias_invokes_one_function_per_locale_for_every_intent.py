"""alias-invokes-one-function-per-locale-for-every-intent."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-invokes-one-function-per-locale-for-every-intent"
GROUP = "code-hook-routing"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_BUILD_BUDGET_S = 480
# Each locale's intents with the utterances that select them.
_LOCALES = {
    "en_US": {"CheckBalance": ["check my balance", "what is my balance", "show my balance"],
              "PayBill": ["pay my bill", "I want to pay a bill", "settle my bill"]},
    "en_GB": {"CheckBalance": ["check my balance", "what is my balance", "show my balance"]},
}

# Fulfillment hook: names the function that ran and the intent and locale it was handed.
_FUNCTION_CODE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["ran"] = context.function_name
    attrs["intent"] = state["intent"]["name"]
    attrs["locale"] = event["bot"]["localeId"]
    return {"sessionState": {"dialogAction": {"type": "Close"},
                             "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
                             "sessionAttributes": attrs},
            "messages": [{"contentType": "PlainText", "content": "done"}]}
'''


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, reads=3, interval_s=2.0, budget_s=90.0):
    """Delete the function's log group until several reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent >= reads:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group still present after {budget_s}s of deletes")
        time.sleep(interval_s)


def _limit(ctx, budget_s):
    """A wait bound under what the runner leaves this check, never below a short floor."""
    left = ctx.time_left()
    return budget_s if left is None else max(20.0, min(budget_s, left - 60.0))


def _until(ctx, read, accept, what, budget_s=_BUILD_BUDGET_S):
    """Poll read() until accept(value); a Failed status or the bound raises with the value."""
    deadline = time.monotonic() + _limit(ctx, budget_s)
    while True:
        value = read()
        if accept(value):
            return value
        assert value != "Failed", f"{what} went to Failed"
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {value!r} at the end of its wait")
        time.sleep(2)


def _assumable(ctx, call, codes, what):
    """Retry call() while a role created moments ago is refused as not yet assumable."""
    deadline = time.monotonic() + _limit(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the new role was never accepted")


def _service_role(ctx, principal, stem):
    """A role only the named service principal may assume, with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx, stem):
    """A fulfillment function; its role grants nothing, so it never writes a log group."""
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", f"{stem}fn")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION_CODE)
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"],
        ("InvalidParameterValueException",), "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still describes 90s after DeleteBot")


def _prompt(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "maxRetries": 1}


def _built_bot(ctx, hooks):
    """A bot built in every locale of _LOCALES; its draft alias maps each locale to hooks[locale]."""
    lm, lam = ctx.client("lexv2-models"), ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bank-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], ("ValidationException",), "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot")
    for locale, intents in _LOCALES.items():
        where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": locale}
        lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
        _until(ctx, lambda w=where: lm.describe_bot_locale(**w)["botLocaleStatus"],
               lambda s: s == "NotBuilt", f"the new {locale} locale")
        for intent, phrases in intents.items():
            lm.create_intent(**where, intentName=intent,
                             sampleUtterances=[{"utterance": p} for p in phrases],
                             fulfillmentCodeHook={"enabled": True})
        lm.build_bot_locale(**where)
    for locale in _LOCALES:
        where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": locale}
        _until(ctx, lambda w=where: lm.describe_bot_locale(**w)["botLocaleStatus"],
               lambda s: s == "Built", f"the {locale} build")
    drafts, more = [], {}
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **more)
        drafts += [a["botAliasId"] for a in page["botAliasSummaries"]
                   if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        more = {"nextToken": page["nextToken"]}
    assert len(drafts) == 1, f"the bot lists {len(drafts)} aliases on DRAFT, expected 1"
    alias_id = drafts[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    source = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}"
    settings = {}
    for locale, (fn_name, fn_arn) in hooks.items():
        lam.add_permission(FunctionName=fn_name, StatementId="lex-alias-invoke",
                           Action="lambda:InvokeFunction", Principal="lexv2.amazonaws.com",
                           SourceAccount=ctx.account, SourceArn=source)
        settings[locale] = {"enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
            "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}
    lm.update_bot_alias(botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
                        botVersion="DRAFT", botAliasLocaleSettings=settings)
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], lambda s: s == "Available", "the alias")
    return bot_id, alias_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An alias runs the one function set for a locale for every intent in that locale.

    Two intents of one locale reach the same function; the other locale reaches its own function.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lr = ctx.client("lexv2-runtime")
    us_name, us_arn = _function(ctx, "us")
    gb_name, gb_arn = _function(ctx, "gb")
    bot_id, alias_id = _built_bot(ctx, {"en_US": (us_name, us_arn), "en_GB": (gb_name, gb_arn)})

    labels = {us_name: "the en_US function", gb_name: "the en_GB function"}
    expected = {
        ("en_US", "check my balance"): (us_name, "CheckBalance"),
        ("en_US", "pay my bill"): (us_name, "PayBill"),
        ("en_GB", "check my balance"): (gb_name, "CheckBalance"),
    }
    for (locale, text), (function, intent) in expected.items():
        turn = lr.recognize_text(botId=bot_id, botAliasId=alias_id, localeId=locale,
                                 sessionId=ctx.unique_name("turn"), text=text)
        attrs = turn["sessionState"].get("sessionAttributes") or {}
        got = (attrs.get("ran"), attrs.get("intent"), attrs.get("locale"))
        ran = labels.get(got[0], "no function of this check")
        assert got == (function, intent, locale), (
            f"{locale} {text!r} ran {ran} for intent {got[1]!r} in locale {got[2]!r}; "
            f"expected the {locale} function for {intent!r}")
        state = turn["sessionState"]["intent"]
        assert (state["name"], state["state"]) == (intent, "Fulfilled"), (
            f"{locale} {text!r} ended with intent {state.get('name')!r} {state.get('state')!r}, "
            f"expected {intent!r} Fulfilled by its hook")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
