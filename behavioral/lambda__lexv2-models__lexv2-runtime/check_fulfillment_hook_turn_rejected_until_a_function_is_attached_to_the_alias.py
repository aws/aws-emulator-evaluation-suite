"""fulfillment-hook-turn-rejected-until-a-function-is-attached-to-the-alias."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-turn-rejected-until-a-function-is-attached-to-the-alias"
GROUP = "fulfillment-hook-attach"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"

# On fulfillment the function records the intent it ran for and closes it with its own message.
_FUNCTION_CODE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    intent = state["intent"]
    attrs["calledFor"] = intent["name"]
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {"dialogAction": {"type": "Close"}, "intent": intent,
                         "sessionAttributes": attrs},
        "messages": [{"contentType": "PlainText",
                      "content": "function fulfilled " + intent["name"]}],
    }
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _gone_ok(undo, *codes):
    """Cleanup wrapper: a delete answered with one of codes is already done; anything else raises."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _budget(ctx, cap_s):
    """A wait bound under what the runner still allows, never below a floor."""
    return max(20.0, min(cap_s, _time_left(ctx) - 60))


def _until(read, done, what, budget_s):
    """Poll read() until done(value); raise with the last value at the deadline."""
    stop = time.monotonic() + budget_s
    value = None
    while time.monotonic() < stop:
        value = read()
        if done(value):
            return value
        time.sleep(2)
    raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")


def _with_fresh_role(ctx, attempt, codes, what):
    """Retry attempt() while a just-created role is not yet usable (10 tries, backing off)."""
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return attempt()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
            last = exc.response["Error"]["Message"]
        if _time_left(ctx) < 90:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was never accepted: {last!r}")


def _service_role(ctx, principal, prefix):
    """An IAM role with no permissions that principal may assume; removed at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The code hook; its role grants nothing, so it never writes a log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-noattach-fn-")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("fulfil.py", _FUNCTION_CODE)
    name = ctx.unique_name("sim2real-xsvc-noattach-")
    arn = _with_fresh_role(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="fulfil.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], ("InvalidParameterValueException",),
        "CreateFunction")
    ctx.on_cleanup(_gone_ok(lambda n=name: lam.delete_function(FunctionName=n),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(lm, bot_id, budget_s):
    """Delete the bot, then wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"the bot was still listed {budget_s:.0f}s after DeleteBot")




def _draft_bot(ctx, intents):
    """A bot with intents built on DRAFT; returns the bot id and its DRAFT alias id."""
    lm = ctx.client("lexv2-models")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-noattach-bot-")
    bot_id = _with_fresh_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-noattach-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], ("ValidationException",), "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b, _budget(ctx, 60)))
    _until(lambda: lm.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
           "bot status", _budget(ctx, 120))
    scope = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**scope, nluIntentConfidenceThreshold=0.40)
    _until(lambda: lm.describe_bot_locale(**scope)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "locale status", _budget(ctx, 120))
    for name, (phrases, hook) in intents.items():
        lm.create_intent(**scope, intentName=name,
                         sampleUtterances=[{"utterance": p} for p in phrases],
                         fulfillmentCodeHook=hook)
    lm.build_bot_locale(**scope)
    _until(lambda: lm.describe_bot_locale(**scope)["botLocaleStatus"],
           lambda s: s in ("Built", "Failed"), "locale build", _budget(ctx, 420))
    built = lm.describe_bot_locale(**scope)
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}")
    alias_id, token = None, None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        for summary in page["botAliasSummaries"]:
            if summary.get("botVersion") == "DRAFT":
                alias_id = summary["botAliasId"]
        token = page.get("nextToken")
        if not token:
            break
    assert alias_id, "the bot lists no alias on its DRAFT version"
    return bot_id, alias_id


def _allow_lex(ctx, fn_name, bot_id, alias_id):
    """Let only this bot alias invoke the function."""
    ctx.client("lambda").add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")


def _attach(ctx, bot_id, alias_id, fn_arn):
    """Attach fn_arn to the alias's locale and wait for the alias to settle."""
    lm = ctx.client("lexv2-models")
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "alias status", _budget(ctx, 120))


def _refusal(call):
    """(code, message) of the error call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and succeeded: {answer!r}")


def _converse_once_attached(ctx, rt, request, refused):
    """RecognizeText until the alias's new function is in effect (bounded, backing off)."""
    pause = 1.0
    for _ in range(10):
        try:
            return rt.recognize_text(**request)
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != refused:
                raise
        if _time_left(ctx) < 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the alias still had no function in effect after it was attached")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A turn reaching a fulfillment hook on an alias with no function attached is refused and
    leaves no session; once the function is attached the identical turn reaches it.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    rt = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    bot_id, alias_id = _draft_bot(ctx, {
        "WaterPlants": (["water the plants", "please water my plants", "the plants need water"],
                        {"enabled": True, "active": True}),
    })
    # The invoke permission exists before any turn, so only the attachment is missing.
    _allow_lex(ctx, fn_name, bot_id, alias_id)
    alias_name = ctx.client("lexv2-models").describe_bot_alias(
        botId=bot_id, botAliasId=alias_id)["botAliasName"]
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("plants-")
    request = {**target, "sessionId": session, "text": "water the plants"}

    refused = ("ValidationException",
               f"Cannot call FulfillmentCodeHook for Intent WaterPlants. BotAlias/LocaleId "
               f"{alias_name}/{_LOCALE} doesn't have an associated Lambda Function.")
    got = _refusal(lambda: rt.recognize_text(**request))
    assert got == refused, f"a hook with no attached function gave {got!r}, expected {refused!r}"
    missing_code, missing_message = _refusal(lambda: rt.get_session(**target, sessionId=session))
    assert missing_code == "ResourceNotFoundException", (
        f"after the refused turn GetSession gave code {missing_code!r}, "
        f"expected 'ResourceNotFoundException'")
    # The message names the session; compare its fixed wording around that id.
    wording = missing_message.replace(session, "<session>")
    want_wording = "The session for user <session> doesn\u2019t exist or has expired."
    assert wording == want_wording, (
        f"after the refused turn GetSession said {wording!r}, expected {want_wording!r}")

    _attach(ctx, bot_id, alias_id, fn_arn)
    ok = _converse_once_attached(ctx, rt, request, refused)
    state = ok["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"]) == ("WaterPlants", "Fulfilled"), (
        f"the turn after attaching ended in {state['intent']!r}")
    said = [m.get("content") for m in ok.get("messages", [])]
    assert said == ["function fulfilled WaterPlants"], (
        f"the turn after attaching said {said!r}, expected only the function's message")
    stored = rt.get_session(**target, sessionId=session)["sessionState"]
    assert (stored.get("sessionAttributes") or {}).get("calledFor") == "WaterPlants", (
        f"GetSession after attaching shows attributes {stored.get('sessionAttributes')!r}; "
        f"the function must have recorded its call")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
