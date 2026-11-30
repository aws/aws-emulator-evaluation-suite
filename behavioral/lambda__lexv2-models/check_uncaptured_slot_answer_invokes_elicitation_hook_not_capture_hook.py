"""uncaptured-slot-answer-invokes-elicitation-hook-not-capture-hook."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "uncaptured-slot-answer-invokes-elicitation-hook-not-capture-hook"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_INTENT = "OrderTea"
_SLOT = "cupSize"
_UTTERANCES = ["order a tea", "i would like a tea", "get me a cup of tea"]
_RETRY = "sizeRetry"
_CAPTURED = "sizeCaptured"
_PROMPT = "What size?"

# Every call appends the invocation label Lex sent to a session attribute and delegates.
_HOOK_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    label = event.get("invocationLabel") or "-"
    attrs["labels"] = (attrs.get("labels", "") + " " + label).strip()
    return {"sessionState": {"dialogAction": {"type": "Delegate"}, "intent": state["intent"],
                             "sessionAttributes": attrs}}
'''


def _undo(fn, *gone_codes):
    """A teardown calling fn(); only the listed codes mean the resource is already gone."""

    def call():
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _seconds(ctx, want, floor=20.0):
    """A wait bound that stays inside the runner's remaining time, never below floor."""
    left = ctx.time_left()
    return want if left is None else max(floor, min(want, left - 15.0))


def _until(ctx, read, accept, what, want=240.0):
    """Read until accept(value) holds; raise naming the last value when the bound runs out."""
    end = time.monotonic() + _seconds(ctx, want)
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)


def _new_role(ctx, principal):
    """A role only the given service may assume, granting nothing."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-lexrole-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": principal}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _once_role_works(ctx, create, what):
    """Retry create() while a just-made role is refused as not yet assumable (ten tries at most)."""
    pause = 1.0
    end = time.monotonic() + _seconds(ctx, 90.0)
    for _ in range(10):
        try:
            return create()
        except ClientError as err:
            if "role" not in err.response["Error"]["Message"].lower() or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what} kept refusing its new role")


def _hook_function(ctx):
    """The check's own hook function; its role grants nothing, so it writes no logs."""
    lam = ctx.client("lambda")
    role_arn = _new_role(ctx, "lambda.amazonaws.com")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    created = _once_role_works(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": blob.getvalue()}, Timeout=5, MemorySize=128,
        Tags={"sim2real": CHECK}), "CreateFunction")
    ctx.on_cleanup(_undo(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", "function state")
    return name, created["FunctionArn"]


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until it is gone, so the role it uses outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = time.monotonic() + _seconds(ctx, 50.0, floor=10.0)
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"bot still {status!r} after DeleteBot")
        time.sleep(2)


def _locale_status(lm, bot_id):
    loc = lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    assert loc["botLocaleStatus"] != "Failed", f"locale failed: {loc.get('failureReasons')!r}"
    return loc["botLocaleStatus"]


def _new_bot(ctx, lm):
    """A bot with an empty en_US draft locale, deleted at cleanup."""
    role_arn = _new_role(ctx, "lexv2.amazonaws.com")
    name = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_id = _once_role_works(ctx, lambda: lm.create_bot(
        botName=name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot status")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: _locale_status(lm, bot_id), lambda s: s == "NotBuilt", "locale status")
    return bot_id


def _build(ctx, lm, bot_id):
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _until(ctx, lambda: _locale_status(lm, bot_id), lambda s: s == "Built", "locale build",
           want=300.0)


def _wire_alias(ctx, lm, lam, bot_id, fn_name, fn_arn):
    """Attach the function to the bot's draft alias; only that alias may invoke it."""
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [s for s in page["botAliasSummaries"] if s.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"the bot lists {len(drafts)} DRAFT aliases, expected one"
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=drafts[0]["botAliasId"])
    alias_id = alias["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], lambda s: s == "Available", "alias status")
    return alias_id


def _say(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "allowInterrupt": False}


def _turn(lr, target, session, text):
    """One text turn: (message contents, labels the hook saw, dialog action, the slot's value)."""
    out = lr.recognize_text(**target, sessionId=session, text=text)
    state = out["sessionState"]
    slot = ((state.get("intent") or {}).get("slots") or {}).get(_SLOT) or {}
    labels = state.get("sessionAttributes", {}).get("labels", "").split()
    return ([m.get("content") for m in out.get("messages", [])], labels,
            state.get("dialogAction", {}), (slot.get("value") or {}).get("interpretedValue"))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An answer Lex cannot capture for a slot invokes its elicitation code hook, not its capture
    hook, and Lex re-prompts; the answer that then fills the slot invokes the capture hook.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id = _new_bot(ctx, lm)
    scope = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    type_id = lm.create_slot_type(
        slotTypeName="CupSize", **scope,
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("small", "medium", "large")],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True}, **scope)["intentId"]
    slot_id = lm.create_slot(
        slotName=_SLOT, slotTypeId=type_id, intentId=intent_id, **scope,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {"messageGroups": _say(_PROMPT)["messageGroups"],
                                    "maxRetries": 2, "allowInterrupt": False},
            "slotCaptureSetting": {
                "codeHook": {"active": True, "enableCodeHookInvocation": True,
                             "invocationLabel": _CAPTURED, "postCodeHookSpecification": {}},
                "elicitationCodeHook": {"enableCodeHookInvocation": True,
                                        "invocationLabel": _RETRY}}})["slotId"]
    lm.update_intent(intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
                     dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}], **scope)
    _build(ctx, lm, bot_id)
    alias_id = _wire_alias(ctx, lm, lam, bot_id, fn_name, fn_arn)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("s")

    msgs, labels, action, value = _turn(lr, target, session, _UTTERANCES[0])
    assert (action.get("type"), action.get("slotToElicit")) == ("ElicitSlot", _SLOT), (
        f"opening the intent gave dialog action {action!r}, expected ElicitSlot {_SLOT!r}")
    assert msgs == [_PROMPT], f"opening the intent returned {msgs!r}, expected the slot prompt"
    assert _RETRY not in labels and _CAPTURED not in labels, (
        f"a slot hook ran before any answer: labels {labels!r}")

    msgs, labels, action, value = _turn(lr, target, session, "a purple elephant")
    assert labels.count(_RETRY) == 1, (
        f"after an uncapturable answer the hook saw labels {labels!r}, expected {_RETRY!r} once")
    assert _CAPTURED not in labels, (
        f"an uncapturable answer invoked the capture hook: labels {labels!r}")
    assert (action.get("type"), action.get("slotToElicit"), value) == ("ElicitSlot", _SLOT, None), (
        f"the retry turn ended in {action!r} with slot value {value!r}, expected ElicitSlot unset")
    assert msgs == [_PROMPT], f"the retry turn returned {msgs!r}, expected the slot prompt again"

    msgs, labels, action, value = _turn(lr, target, session, "medium")
    assert value == "medium", f"the answer after the retry filled the slot with {value!r}"
    assert labels.count(_CAPTURED) == 1, (
        f"the captured answer reached the hook with labels {labels!r}, expected {_CAPTURED!r} once")
    assert action.get("type") == "Close", f"the filled intent ended with dialog action {action!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
