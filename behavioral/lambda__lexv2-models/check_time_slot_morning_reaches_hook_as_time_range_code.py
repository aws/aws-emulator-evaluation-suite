"""time-slot-morning-reaches-hook-as-time-range-code."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "time-slot-morning-reaches-hook-as-time-range-code"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
_INTENT = "BookDelivery"
_SLOT = "deliveryTime"
_UTTERANCES = ["book a delivery", "schedule a delivery", "arrange a delivery"]

# The fulfillment hook stores the slot value object Lex handed it, as JSON, in the session.
_HOOK_SOURCE = '''
import json


def handler(event, context):
    state = event["sessionState"]
    intent = dict(state["intent"], state="Fulfilled")
    attrs = dict(state.get("sessionAttributes") or {})
    slot = (intent.get("slots") or {}).get("deliveryTime") or {}
    attrs["received"] = json.dumps(slot.get("value"))
    return {"sessionState": {"dialogAction": {"type": "Close"}, "intent": intent,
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


def _deliver_at(lr, target, session, answer):
    """Open the intent, answer the time prompt; return (slot value object, hook's copy, state)."""
    first = lr.recognize_text(**target, sessionId=session, text=_UTTERANCES[1])
    action = first["sessionState"]["dialogAction"]
    assert (action.get("type"), action.get("slotToElicit")) == ("ElicitSlot", _SLOT), (
        f"opening the intent gave dialog action {action!r}, expected ElicitSlot {_SLOT!r}")
    out = lr.recognize_text(**target, sessionId=session, text=answer)
    intent = out["sessionState"]["intent"]
    value = ((intent.get("slots") or {}).get(_SLOT) or {}).get("value")
    received = out["sessionState"].get("sessionAttributes", {}).get("received")
    return value, None if received is None else json.loads(received), intent.get("state")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An AMAZON.Time answer of 'morning' resolves to the range code MO, in both interpretedValue
    and resolvedValues, and the fulfillment function receives exactly that; a clock time does not.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/built-in-slot-time.html
    """
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id = _new_bot(ctx, lm)
    scope = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 fulfillmentCodeHook={"enabled": True}, **scope)["intentId"]
    slot_id = lm.create_slot(
        slotName=_SLOT, slotTypeId="AMAZON.Time", intentId=intent_id, **scope,
        valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
            "messageGroups": _say("When should we deliver?")["messageGroups"],
            "maxRetries": 1, "allowInterrupt": False}})["slotId"]
    lm.update_intent(intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
                     fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}], **scope)
    _build(ctx, lm, bot_id)
    alias_id = _wire_alias(ctx, lm, lam, bot_id, fn_name, fn_arn)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    value, received, state = _deliver_at(lr, target, ctx.unique_name("s"), "in the morning")
    assert state == "Fulfilled", f"the morning answer left the intent {state!r}, not Fulfilled"
    assert (value or {}).get("interpretedValue") == "MO", (
        f"RecognizeText reports the slot value {value!r}, expected interpretedValue 'MO'")
    assert (value or {}).get("resolvedValues") == ["MO"], (
        f"RecognizeText reports the slot value {value!r}, expected resolvedValues ['MO']")
    assert received is not None and (
        received.get("interpretedValue"), received.get("resolvedValues")) == ("MO", ["MO"]), (
        f"the fulfillment function received {received!r}, expected MO and ['MO']")

    value, received, state = _deliver_at(lr, target, ctx.unique_name("s"), "10:00 AM")
    assert state == "Fulfilled", f"the clock answer left the intent {state!r}, not Fulfilled"
    assert received is not None and (
        received.get("interpretedValue"), received.get("resolvedValues")) == ("10:00", ["10:00"]), (
        f"for '10:00 AM' the function received {received!r}, expected 10:00 and ['10:00']")
    assert received == value, f"the function received {received!r}, Lex reported {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
