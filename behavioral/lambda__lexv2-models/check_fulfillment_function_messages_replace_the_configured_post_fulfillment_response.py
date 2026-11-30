"""fulfillment-function-messages-replace-the-configured-post-fulfillment-response."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-function-messages-replace-the-configured-post-fulfillment-response"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_CONFIGURED = "Your order is placed."
_SPEAKS = "OrderCoffee"
_SILENT = "OrderTea"
_PHRASES = {
    _SPEAKS: ["order a coffee", "i want a cup of coffee", "get me an espresso"],
    _SILENT: ["order a tea", "i want a cup of tea", "get me a green tea"],
}

# The function fulfils every intent; for the coffee intent it also returns its own message,
# derived from what the user typed, and for the tea intent it returns no message at all.
_FUNCTION = '''
def handler(event, context):
    name = event["sessionState"]["intent"]["name"]
    answer = {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": name, "state": "Fulfilled"},
        },
    }
    if name == "OrderCoffee":
        heard = event.get("inputTranscript", "")
        answer["messages"] = [{"contentType": "PlainText", "content": "brewing: " + heard[::-1]}]
    return answer
'''


def _teardown(undo, *not_found):
    """A cleanup running undo(); it returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, what, cap_s=300.0):
    """Poll read() until done(value); the wait never outlasts the check's own budget."""
    left = ctx.time_left()
    budget = min(cap_s, max(30.0, (left if left is not None else cap_s) - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(2)


def _assumable(ctx, call, what):
    """Run call() while a just-created role is still propagating (bounded, backing off)."""
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        left = ctx.time_left()
        if left is not None and left < 90:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what} never accepted its new role: {last!r}")


def _service_role(ctx, principal, stem):
    """An IAM role only the given service principal may assume, with no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The code hook function; without log permissions it writes no log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "orderfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION)
    name = ctx.unique_name("sim2real-xsvc-orderfn-")
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="index.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot, then wait until it is gone so the role it uses outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 60.0) - 5.0))
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described after DeleteBot")


def _wired_bot(ctx, intents):
    """A built bot whose intents (name to CreateIntent settings) use the check's function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "orderbot")
    fn_name, fn_arn = _function(ctx)
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-orderbot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "bot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot status")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "new locale status")
    ids = {}
    for intent, settings in intents.items():
        ids[intent] = lm.create_intent(**draft, intentName=intent, **settings)["intentId"]
    _build(ctx, lm, draft)
    test_aliases = [a for a in lm.list_bot_aliases(botId=bot_id)["botAliasSummaries"]
                    if a["botVersion"] == "DRAFT"]
    assert len(test_aliases) == 1, f"the bot has {len(test_aliases)} DRAFT aliases, expected 1"
    alias_id, alias_name = test_aliases[0]["botAliasId"], test_aliases[0]["botAliasName"]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "alias status")
    return draft, alias_id, ids


def _build(ctx, lm, draft):
    """Build the DRAFT locale and require that it ends Built."""
    lm.build_bot_locale(**draft)
    _until(ctx, lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"],
           lambda s: s in ("Built", "Failed"), "locale build")
    status = lm.describe_bot_locale(**draft)["botLocaleStatus"]
    assert status == "Built", f"the locale build ended {status!r}, expected 'Built'"


def _reply(message):
    """A ResponseSpecification holding one plain-text message."""
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": message}}}],
            "allowInterrupt": False}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Messages a fulfillment function returns are what the user gets instead of the intent's
    configured post-fulfillment success response; a function returning none leaves it in place.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/streaming-progress.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    hook = {"enabled": True, "active": True,
            "postFulfillmentStatusSpecification": {"successResponse": _reply(_CONFIGURED)}}
    draft, alias_id, ids = _wired_bot(ctx, {
        name: {"sampleUtterances": [{"utterance": p} for p in phrases],
               "fulfillmentCodeHook": hook}
        for name, phrases in _PHRASES.items()})

    stored = lm.describe_intent(**draft, intentId=ids[_SPEAKS])["fulfillmentCodeHook"]
    configured = stored["postFulfillmentStatusSpecification"]["successResponse"]
    kept = configured["messageGroups"][0]["message"]["plainTextMessage"]["value"]
    assert kept == _CONFIGURED, f"the intent stores success response {kept!r}, expected {_CONFIGURED!r}"

    target = {"botId": draft["botId"], "botAliasId": alias_id, "localeId": _LOCALE}
    said = "order a coffee"
    spoken = lr.recognize_text(**target, sessionId=ctx.unique_name("s"), text=said)
    intent = spoken["sessionState"]["intent"]
    assert (intent["name"], intent["state"]) == (_SPEAKS, "Fulfilled"), (
        f"the coffee turn ended on {intent!r}, expected {_SPEAKS} Fulfilled"
    )
    contents = [m.get("content") for m in spoken.get("messages", [])]
    assert contents == [f"brewing: {said[::-1]}"], (
        f"the coffee turn answered {contents!r}, expected only the function's own message"
    )

    quiet = lr.recognize_text(**target, sessionId=ctx.unique_name("s"), text="order a tea")
    intent = quiet["sessionState"]["intent"]
    assert (intent["name"], intent["state"]) == (_SILENT, "Fulfilled"), (
        f"the tea turn ended on {intent!r}, expected {_SILENT} Fulfilled"
    )
    contents = [m.get("content") for m in quiet.get("messages", [])]
    assert contents == [_CONFIGURED], (
        f"the tea turn answered {contents!r}, expected the configured success response "
        f"{_CONFIGURED!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
