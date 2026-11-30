"""dialog-hook-elicit-slot-steers-lex-to-the-slot-it-names."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-elicit-slot-steers-lex-to-the-slot-it-names"
GROUP = "dialog-code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderTea"

# Dialog hook: asks for Cups itself, ahead of the higher-priority Size slot, then for Size,
# and closes the intent once both hold a value.
_HOOK_SOURCE = '''
PROMPTS = {"Cups": "How many cups would you like first?", "Size": "And which size for those?"}


def handler(event, context):
    intent = event["sessionState"]["intent"]
    slots = intent.get("slots") or {}
    for wanted in ("Cups", "Size"):
        if not slots.get(wanted):
            return {
                "sessionState": {
                    "dialogAction": {"type": "ElicitSlot", "slotToElicit": wanted},
                    "intent": {"name": intent["name"], "slots": slots, "state": "InProgress"},
                },
                "messages": [{"contentType": "PlainText", "content": PROMPTS[wanted]}],
            }
    return {"sessionState": {"dialogAction": {"type": "Close"},
                             "intent": {"name": intent["name"], "slots": slots,
                                        "state": "Fulfilled"}},
            "messages": [{"contentType": "PlainText", "content": "Order placed."}]}
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """Run undo(); a code in gone_codes means already deleted, anything else raises."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _poll(read, done, what, budget_s):
    """Read until done(value) holds; a Failed status or the deadline raises."""
    stop = time.monotonic() + budget_s
    value = None
    while time.monotonic() < stop:
        value = read()
        if done(value):
            return value
        if value == "Failed":
            raise AssertionError(f"{what} went to Failed")
        time.sleep(2)
    raise AssertionError(f"{what} was still {value!r} after {budget_s:.0f}s")


def _assumable_retry(call, what):
    """Retry call() while a role created moments ago is not yet usable by the service."""
    pause, last = 1.0, None
    for _ in range(9):
        try:
            return call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                     "ValidationException"):
                raise
            last = err.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the role stayed unusable; last refusal {last!r}")


def _service_role(ctx, principal, stem):
    """A permissionless role trusting principal, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The hook function; its role grants nothing, so it never writes a log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "teahook")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-teahook-")
    arn = _assumable_retry(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(lm, bot_id):
    """Delete the bot and wait for it to be gone, so its role is removed after it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 60
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still described 60s after DeleteBot")


def _slot(lm, where, intent_id, name, type_id, prompt):
    """A required slot with one prompt; returns its id."""
    spec = {"slotConstraint": "Required", "promptSpecification": {
        "maxRetries": 1,
        "messageGroups": [{"message": {"plainTextMessage": {"value": prompt}}}]}}
    return lm.create_slot(slotName=name, slotTypeId=type_id, intentId=intent_id,
                          valueElicitationSetting=spec, **where)["slotId"]


def _hooked_bot(ctx, fn_name, fn_arn):
    """A built tea bot whose draft alias runs fn_arn as its dialog code hook."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "teabot")
    bot_name = ctx.unique_name("sim2real-xsvc-teabot-")
    bot_id = _assumable_retry(lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _poll(lambda: lm.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          "bot", 120)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(nluIntentConfidenceThreshold=0.40, **where)
    _poll(lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "NotBuilt", "locale", 120)
    size_type = lm.create_slot_type(
        slotTypeName="TeaSize", valueSelectionSetting={"resolutionStrategy": "TopResolution"},
        slotTypeValues=[{"sampleValue": {"value": "large"}, "synonyms": [{"value": "big"}]},
                        {"sampleValue": {"value": "small"}, "synonyms": [{"value": "tiny"}]}],
        **where)["slotTypeId"]
    utterances = [{"utterance": u} for u in
                  ("order some tea", "i would like tea", "get me tea", "order a {Size} tea")]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True}, **where)["intentId"]
    size_id = _slot(lm, where, intent_id, "Size", size_type, "Which size of tea?")
    cups_id = _slot(lm, where, intent_id, "Cups", "AMAZON.Number", "How many cups?")
    lm.update_intent(intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
                     dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": size_id},
                                     {"priority": 2, "slotId": cups_id}], **where)
    lm.build_bot_locale(**where)
    _poll(lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "Built", "locale build", max(60, min(420, _time_left(ctx) - 120)))
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"the new bot lists {len(drafts)} DRAFT aliases, expected 1"
    alias_id, alias_name = drafts[0]["botAliasId"], drafts[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _poll(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
          lambda s: s == "Available", "alias", 120)
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dialog hook's ElicitSlot reply, naming the intent, makes Lex ask for the slot it names.

    Lex returns that dialog action and prompt, and fills the named slot from the next answer.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    target = _hooked_bot(ctx, fn_name, fn_arn)
    session = ctx.unique_name("sim2real-tea-")

    first = lr.recognize_text(sessionId=session, text="order some tea", **target)
    state = first["sessionState"]
    assert state["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "Cups"}, (
        f"the first turn's dialog action is {state.get('dialogAction')!r}, expected the hook's "
        f"ElicitSlot of Cups ahead of the priority-1 Size slot"
    )
    assert state["intent"]["name"] == _INTENT, (
        f"the first turn names intent {state['intent'].get('name')!r}, expected {_INTENT!r}"
    )
    assert [m.get("content") for m in first.get("messages", [])] == [
        "How many cups would you like first?"], (
        f"the first turn prompted {first.get('messages')!r}, expected only the hook's prompt"
    )

    second = lr.recognize_text(sessionId=session, text="3", **target)
    state = second["sessionState"]
    cups = (state["intent"]["slots"].get("Cups") or {}).get("value", {})
    assert cups.get("interpretedValue") == "3", (
        f"after answering 3 the Cups slot holds {cups!r}, expected interpretedValue '3' because "
        f"the hook had Lex elicit Cups"
    )
    assert state["intent"]["slots"].get("Size") is None, (
        f"the Size slot holds {state['intent']['slots'].get('Size')!r}, expected it still empty"
    )
    assert state["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "Size"}, (
        f"the second turn's dialog action is {state.get('dialogAction')!r}, expected the hook's "
        f"ElicitSlot of Size"
    )
    assert [m.get("content") for m in second.get("messages", [])] == [
        "And which size for those?"], (
        f"the second turn prompted {second.get('messages')!r}, expected only the hook's prompt"
    )

    third = lr.recognize_text(sessionId=session, text="big", **target)
    state = third["sessionState"]
    size = (state["intent"]["slots"].get("Size") or {}).get("value", {})
    assert size.get("interpretedValue") == "large", (
        f"after answering big the Size slot holds {size!r}, expected it resolved to 'large'"
    )
    assert (state["dialogAction"]["type"], state["intent"]["state"]) == ("Close", "Fulfilled"), (
        f"the last turn ended {state.get('dialogAction')!r} with intent state "
        f"{state['intent'].get('state')!r}, expected the hook's Close and Fulfilled"
    )
    stored = lr.get_session(sessionId=session, **target)["sessionState"]["intent"]
    assert (stored["state"], stored["slots"]["Cups"]["value"]["interpretedValue"]) == (
        "Fulfilled", "3"), (
        f"GetSession reads intent state {stored.get('state')!r} and slots "
        f"{stored.get('slots')!r}, expected Fulfilled with Cups 3"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
