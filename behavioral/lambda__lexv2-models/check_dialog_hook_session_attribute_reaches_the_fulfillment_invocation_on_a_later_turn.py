"""dialog-hook-session-attribute-reaches-the-fulfillment-invocation-on-a-later-turn."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-session-attribute-reaches-the-fulfillment-invocation-on-a-later-turn"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_INTENT = "BookRoom"
_SLOT = "nights"
_OPENING = "reserve a hotel room"
_PHRASES = ["book a room", "reserve a hotel room", "i need a room for my trip"]

# As a dialog hook the function creates one session attribute (once) and delegates; as the
# fulfillment hook it answers with the attribute and slot value it was handed.
_FUNCTION = '''
def handler(event, context):
    state = event["sessionState"]
    intent = state["intent"]
    attrs = dict(state.get("sessionAttributes") or {})
    if event["invocationSource"] == "DialogCodeHook":
        attrs.setdefault("openedWith", event.get("inputTranscript", "")[::-1])
        attrs.setdefault("label", event.get("invocationLabel") or "")
        return {"sessionState": {"sessionAttributes": attrs,
                                 "dialogAction": {"type": "Delegate"}, "intent": intent}}
    slot = (intent.get("slots") or {}).get("nights") or {}
    nights = (slot.get("value") or {}).get("interpretedValue", "")
    return {
        "sessionState": {"sessionAttributes": attrs, "dialogAction": {"type": "Close"},
                         "intent": {"name": intent["name"], "slots": intent.get("slots"),
                                    "state": "Fulfilled"}},
        "messages": [{"contentType": "PlainText",
                      "content": "fulfilled " + nights + " for " + attrs.get("openedWith", "-")}],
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
    role = _service_role(ctx, "lambda.amazonaws.com", "roomfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION)
    name = ctx.unique_name("sim2real-xsvc-roomfn-")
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


def _wired_bot(ctx, intents, prepare):
    """A built bot whose intents use the check's function; prepare() runs before the build."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "roombot")
    fn_name, fn_arn = _function(ctx)
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-roombot-"), roleArn=bot_role,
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
    prepare(lm, draft, ids)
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


def _add_slot(ctx, lm, draft, intent_id, settings):
    """Give the intent one required number slot and make it the first to elicit."""
    prompt = {"messageGroups": [{"message": {"plainTextMessage": {"value": "How many nights?"}}}],
              "maxRetries": 1, "allowInterrupt": False}
    slot_id = lm.create_slot(**draft, intentId=intent_id, slotName=_SLOT, slotTypeId="AMAZON.Number",
                             valueElicitationSetting={"slotConstraint": "Required",
                                                      "promptSpecification": prompt})["slotId"]
    lm.update_intent(**draft, intentId=intent_id, intentName=_INTENT,
                     slotPriorities=[{"priority": 1, "slotId": slot_id}], **settings)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A session attribute the dialog code hook creates in its response is stored by Lex, returned
    to the caller and handed to the fulfillment invocation of a later turn that sends no state.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    settings = {
        "sampleUtterances": [{"utterance": p} for p in _PHRASES],
        "dialogCodeHook": {"enabled": True},
        "initialResponseSetting": {"codeHook": {
            "active": True, "enableCodeHookInvocation": True, "invocationLabel": "opening",
            "postCodeHookSpecification": {}}},
        "fulfillmentCodeHook": {"enabled": True, "active": True},
    }
    draft, alias_id, ids = _wired_bot(ctx, {_INTENT: settings},
                                      prepare=lambda lm_, d, i: _add_slot(ctx, lm_, d, i[_INTENT],
                                                                          settings))
    target = {"botId": draft["botId"], "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("s")

    first = lr.recognize_text(**target, sessionId=session, text=_OPENING)
    state = first["sessionState"]
    assert state["dialogAction"].get("slotToElicit") == _SLOT, (
        f"the opening turn's next action is {state['dialogAction']!r}, expected to elicit {_SLOT}"
    )
    assert state.get("sessionAttributes") == {"openedWith": _OPENING[::-1], "label": "opening"}, (
        f"the opening turn returned attributes {state.get('sessionAttributes')!r}, expected the "
        f"dialog hook's openedWith and its invocation label"
    )

    second = lr.recognize_text(**target, sessionId=session, text="3")
    state = second["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the second turn ended on {state.get('intent')!r}, expected {_INTENT} Fulfilled"
    )
    contents = [m.get("content") for m in second.get("messages", [])]
    assert contents == [f"fulfilled 3 for {_OPENING[::-1]}"], (
        f"the fulfillment invocation answered {contents!r}, expected it to see nights=3 and the "
        f"attribute the dialog hook created"
    )
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert stored.get("sessionAttributes", {}).get("openedWith") == _OPENING[::-1], (
        f"GetSession reads attributes {stored.get('sessionAttributes')!r}, expected openedWith kept"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
