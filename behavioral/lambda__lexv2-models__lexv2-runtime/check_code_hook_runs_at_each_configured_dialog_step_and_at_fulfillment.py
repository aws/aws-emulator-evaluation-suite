"""code-hook-runs-at-each-configured-dialog-step-and-at-fulfillment."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-runs-at-each-configured-dialog-step-and-at-fulfillment"
GROUP = "code-hook-steps"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "ReserveDesk"
_SLOT = "Zone"

# Each call appends "<invocationSource>:<invocationLabel>" to the "steps" session attribute,
# lets Lex pick the next step at dialog hooks and closes the intent at fulfillment.
_FUNCTION_CODE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    step = event["invocationSource"] + ":" + (event.get("invocationLabel") or "")
    attrs["steps"] = attrs["steps"] + "," + step if attrs.get("steps") else step
    intent = state["intent"]
    if event["invocationSource"] != "FulfillmentCodeHook":
        return {"sessionState": {"dialogAction": {"type": "Delegate"}, "intent": intent,
                                 "sessionAttributes": attrs}}
    zone = (((intent.get("slots") or {}).get("Zone") or {}).get("value") or {})
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {"dialogAction": {"type": "Close"}, "intent": intent,
                         "sessionAttributes": attrs},
        "messages": [{"contentType": "PlainText",
                      "content": "desk held in " + zone.get("interpretedValue", "?")}],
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
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-stepfn-")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("steps.py", _FUNCTION_CODE)
    name = ctx.unique_name("sim2real-xsvc-steps-")
    arn = _with_fresh_role(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="steps.handler", Role=role,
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


def _say(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "maxRetries": 1, "allowInterrupt": True}


def _hook(label, then):
    """A dialog code hook step with label; after it succeeds, the dialog goes to then."""
    return {"enableCodeHookInvocation": True, "active": True, "invocationLabel": label,
            "postCodeHookSpecification": {"successNextStep": {"dialogAction": then}}}


def _bot(ctx):
    """A built bot whose intent calls the code hook at every step; returns ids and the function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-stepbot-")
    fn_name, fn_arn = _function(ctx)
    bot_id = _with_fresh_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-steps-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], ("ValidationException",), "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b, _budget(ctx, 60)))
    _until(lambda: lm.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
           "bot status", _budget(ctx, 120))
    scope = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**scope, nluIntentConfidenceThreshold=0.40)
    _until(lambda: lm.describe_bot_locale(**scope)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "locale status", _budget(ctx, 120))
    zone_type = lm.create_slot_type(
        **scope, slotTypeName="DeskZone",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("north", "south")],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    utterances = [{"utterance": u} for u in
                  ("reserve a desk", "I need a desk", "book me a desk please")]
    intent_id = lm.create_intent(**scope, intentName=_INTENT,
                                 sampleUtterances=utterances)["intentId"]
    slot_id = lm.create_slot(
        **scope, intentId=intent_id, slotName=_SLOT, slotTypeId=zone_type,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": _say("Which zone, north or south?"),
            "slotCaptureSetting": {
                "captureNextStep": {"dialogAction": {"type": "InvokeDialogCodeHook"}},
                "codeHook": _hook("zoneCaptured", {"type": "ConfirmIntent"}),
                "elicitationCodeHook": {"enableCodeHookInvocation": True,
                                        "invocationLabel": "zoneRetry"},
            },
        })["slotId"]
    lm.update_intent(
        **scope, intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
        dialogCodeHook={"enabled": True},
        initialResponseSetting={
            "nextStep": {"dialogAction": {"type": "InvokeDialogCodeHook"}},
            "codeHook": _hook("opening", {"type": "ElicitSlot", "slotToElicit": _SLOT}),
        },
        intentConfirmationSetting={
            "promptSpecification": _say("Hold a desk in the {Zone} zone?"),
            "declinationResponse": {"messageGroups": [
                {"message": {"plainTextMessage": {"value": "No desk held."}}}]},
            "confirmationNextStep": {"dialogAction": {"type": "InvokeDialogCodeHook"}},
            "codeHook": _hook("confirmed", {"type": "FulfillIntent"}),
        },
        fulfillmentCodeHook={"enabled": True, "active": True})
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
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "alias status", _budget(ctx, 120))
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """With dialog code hooks on, Lex calls the alias's function on each input and at the initial
    response, slot retry, slot capture and confirmation steps under their labels, then fulfills.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    rt = ctx.client("lexv2-runtime")
    target = _bot(ctx)
    session = ctx.unique_name("desk-")

    def turn(text):
        reply = rt.recognize_text(**target, sessionId=session, text=text)
        state = reply["sessionState"]
        return state, (state.get("sessionAttributes") or {}).get("steps", "")

    state, steps = turn("reserve a desk")
    assert steps == "DialogCodeHook:opening", f"after the opening turn the hook saw {steps!r}"
    assert state["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": _SLOT}, (
        f"after the opening hook the dialog is {state['dialogAction']!r}, expected ElicitSlot")

    state, steps = turn("purple")
    assert steps == "DialogCodeHook:opening,DialogCodeHook:zoneRetry", (
        f"an unmatched zone left the steps {steps!r}; the retry hook must run before re-asking")
    assert state["dialogAction"].get("slotToElicit") == _SLOT, (
        f"after an unmatched zone the dialog is {state['dialogAction']!r}, expected the slot again")

    state, steps = turn("north")
    # The input answering a retried prompt reaches the hook under the retry label first.
    want = "DialogCodeHook:opening,DialogCodeHook:zoneRetry,DialogCodeHook:zoneRetry,"
    want += "DialogCodeHook:zoneCaptured"
    assert steps == want, f"a captured zone left the steps {steps!r}, expected {want!r}"
    assert state["dialogAction"]["type"] == "ConfirmIntent", (
        f"after the capture hook the dialog is {state['dialogAction']!r}, expected ConfirmIntent")

    reply = rt.recognize_text(**target, sessionId=session, text="yes")
    final = reply["sessionState"]
    # The answer to the confirmation prompt, which carries no label, reaches the hook before
    # the confirmation step's own labelled call and the fulfillment call.
    expected = want + ",DialogCodeHook:,DialogCodeHook:confirmed,FulfillmentCodeHook:"
    assert final["sessionAttributes"].get("steps") == expected, (
        f"the confirmed turn ended with steps {final['sessionAttributes'].get('steps')!r}, "
        f"expected {expected!r}")
    assert (final["intent"]["name"], final["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the confirmed turn ended in {final['intent']!r}")
    assert [m.get("content") for m in reply.get("messages", [])] == ["desk held in north"], (
        f"the fulfilled turn said {reply.get('messages')!r}, expected only the hook's message")

    stored = rt.get_session(**target, sessionId=session)["sessionState"]
    assert stored["sessionAttributes"].get("steps") == expected, (
        f"GetSession holds steps {stored['sessionAttributes'].get('steps')!r}, "
        f"expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
