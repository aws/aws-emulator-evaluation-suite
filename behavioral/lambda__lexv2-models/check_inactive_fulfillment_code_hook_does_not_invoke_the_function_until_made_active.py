"""inactive-fulfillment-code-hook-does-not-invoke-the-function-until-made-active."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inactive-fulfillment-code-hook-does-not-invoke-the-function-until-made-active"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_CONFIGURED = "We have your request."
_LIVE = "OpenAccount"
_IDLE = "CloseAccount"
_PHRASES = {
    _LIVE: ["open a new account", "i want to open an account", "start a checking account"],
    _IDLE: ["close my account", "i want to close my account", "shut down my account"],
}

# The function marks the session with the intent it ran for and answers with its own message.
_FUNCTION = '''
def handler(event, context):
    state = event["sessionState"]
    name = state["intent"]["name"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["ranFor"] = name
    return {
        "sessionState": {
            "sessionAttributes": attrs,
            "dialogAction": {"type": "Close"},
            "intent": {"name": name, "state": "Fulfilled"},
        },
        "messages": [{"contentType": "PlainText", "content": "handled " + name}],
    }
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
    role = _service_role(ctx, "lambda.amazonaws.com", "acctfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION)
    name = ctx.unique_name("sim2real-xsvc-acctfn-")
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
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "acctbot")
    fn_name, fn_arn = _function(ctx)
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-acctbot-"), roleArn=bot_role,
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


def _settings(phrases, active):
    """CreateIntent or UpdateIntent settings: an enabled fulfillment hook, active or not."""
    return {"sampleUtterances": [{"utterance": p} for p in phrases],
            "fulfillmentCodeHook": {
                "enabled": True, "active": active,
                "postFulfillmentStatusSpecification": {"successResponse": _reply(_CONFIGURED)}}}


def _turn(ctx, lr, target, text):
    """One RecognizeText turn in a fresh session: (intent name, state, attributes, messages)."""
    out = lr.recognize_text(**target, sessionId=ctx.unique_name("s"), text=text)
    state = out["sessionState"]
    return (state["intent"]["name"], state["intent"]["state"],
            state.get("sessionAttributes") or {}, [m.get("content") for m in out.get("messages", [])])


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An enabled fulfillment code hook marked inactive is not run: the intent stays ready
    for fulfillment with no function effect, and marking it active makes the function run.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    draft, alias_id, ids = _wired_bot(ctx, {_LIVE: _settings(_PHRASES[_LIVE], True),
                                            _IDLE: _settings(_PHRASES[_IDLE], False)})
    stored = lm.describe_intent(**draft, intentId=ids[_IDLE])["fulfillmentCodeHook"]
    assert (stored["enabled"], stored.get("active")) == (True, False), (
        f"the idle intent stores enabled/active {stored['enabled']!r}/{stored.get('active')!r}, "
        f"expected True/False"
    )
    target = {"botId": draft["botId"], "botAliasId": alias_id, "localeId": _LOCALE}

    # The active twin proves the alias reaches the function on this same bot.
    name, status, attrs, said = _turn(ctx, lr, target, "open a new account")
    assert (name, status) == (_LIVE, "Fulfilled"), f"the active turn ended {name!r} {status!r}"
    assert attrs.get("ranFor") == _LIVE and said == [f"handled {_LIVE}"], (
        f"the active hook left attributes {attrs!r} and messages {said!r}, expected its own mark"
    )

    name, status, attrs, said = _turn(ctx, lr, target, "close my account")
    assert (name, status) == (_IDLE, "ReadyForFulfillment"), (
        f"the inactive turn ended {name!r} {status!r}, expected {_IDLE} ReadyForFulfillment"
    )
    assert "ranFor" not in attrs, (
        f"the inactive hook's function still ran: the session carries ranFor={attrs['ranFor']!r}"
    )
    assert said == [], (
        f"the inactive turn answered {said!r}, expected no message"
    )

    lm.update_intent(**draft, intentId=ids[_IDLE], intentName=_IDLE,
                     **_settings(_PHRASES[_IDLE], True))
    _build(ctx, lm, draft)
    name, status, attrs, said = _turn(ctx, lr, target, "close my account")
    assert (name, status) == (_IDLE, "Fulfilled"), f"the reactivated turn ended {name!r} {status!r}"
    assert attrs.get("ranFor") == _IDLE and said == [f"handled {_IDLE}"], (
        f"once active the hook left attributes {attrs!r} and messages {said!r}, expected the "
        f"function's mark for {_IDLE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
