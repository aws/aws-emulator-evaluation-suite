"""fulfillment-hook-response-over-50-kib-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-response-over-50-kib-is-rejected"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderPizza"
_UTTERANCES = ["order a pizza", "i want a pizza", "a {Topping} pizza please"]
# The documented, non-adjustable maximum output size of a function Lex invokes: 50 KB.
_LIMIT = 50 * 1024

# On fulfillment the hook pads a request attribute so that its JSON response is exactly the
# number of bytes the request names, and states that serialized length in a fixed-width attribute.
_HOOK = r'''
import json


def handler(event, context):
    state = event.get("sessionState") or {}
    intent = dict(state.get("intent") or {})
    if event.get("invocationSource") != "FulfillmentCodeHook":
        return {"sessionState": {"intent": intent, "dialogAction": {"type": "Delegate"}}}
    intent["state"] = "Fulfilled"
    reply = {"sessionState": {"intent": intent, "dialogAction": {"type": "Close"}},
             "requestAttributes": {"bytes": "000000", "pad": ""}}
    size = int((event.get("requestAttributes") or {}).get("size", "0"))
    reply["requestAttributes"]["pad"] = "x" * max(0, size - len(json.dumps(reply)))
    reply["requestAttributes"]["bytes"] = "%06d" % len(json.dumps(reply))
    return reply
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _error(call):
    """(code, message) of the error call() raises; an unexpected success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *gone_codes):
    """Run undo(); a code in gone_codes means already deleted, anything else raises."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _status_poll(read, done, label, ctx, cap_s=300.0):
    """Read a status until it is in done, within the time the check has left."""
    budget = max(30.0, min(cap_s, _time_left(ctx) - 60.0))
    deadline = time.monotonic() + budget
    last = None
    while time.monotonic() < deadline:
        last = read()
        if last in done:
            return last
        assert last != "Failed", f"{label} reached Failed"
        time.sleep(2)
    raise AssertionError(
        f"{label} was {last!r} after {budget:.0f}s, expected one of {sorted(done)}")


def _first_use_of_role(ctx, make):
    """Retry make() while a just-created role is not assumable yet, backing off."""
    pause, why = 1.0, None
    for _ in range(10):
        try:
            return make()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            why = exc.response["Error"]["Message"]
        if _time_left(ctx) < 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"a new role was still refused: {why!r}")


def _service_role(ctx, principal):
    """A role only the given service principal may assume, carrying no permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-big-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot once it is idle and wait until it is gone, before its role goes."""
    _status_poll(lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available", "Inactive"},
                 "bot before deletion", ctx, cap_s=120)
    lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still existed 60s after DeleteBot")


def _hooked_bot(ctx):
    """A built bot whose one-slot intent is fulfilled by the check's function."""
    lam, lm = ctx.client("lambda"), ctx.client("lexv2-models")
    fn_role = _service_role(ctx, "lambda.amazonaws.com")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    fn = ctx.unique_name("sim2real-xsvc-big-fn-")
    fn_arn = _first_use_of_role(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="hook.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"])
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot = _first_use_of_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-big-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"])
    ctx.on_cleanup(lambda b=bot: _remove_bot(ctx, lm, b))
    _status_poll(lambda: lm.describe_bot(botId=bot)["botStatus"], {"Available"}, "bot", ctx)
    draft = {"botId": bot, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _status_poll(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], {"NotBuilt"},
                 "locale", ctx)
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(**draft, intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True},
                                 fulfillmentCodeHook={"enabled": True})["intentId"]
    kind = lm.create_slot_type(
        **draft, slotTypeName="Toppings",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("olive", "onion", "basil")],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    slot_id = lm.create_slot(
        **draft, intentId=intent_id, slotName="Topping", slotTypeId=kind,
        valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
            "messageGroups": [{"message": {"plainTextMessage": {"value": "Which topping?"}}}],
            "maxRetries": 1}})["slotId"]
    lm.update_intent(**draft, intentId=intent_id, intentName=_INTENT,
                     sampleUtterances=utterances, dialogCodeHook={"enabled": True},
                     fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}])
    lm.build_bot_locale(**draft)
    _status_poll(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], {"Built"},
                 "locale build", ctx)

    alias_id = "TSTALIASID"
    alias = lm.describe_bot_alias(botId=bot, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot}/{alias_id}")
    lm.update_bot_alias(
        botId=bot, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _status_poll(lambda: lm.describe_bot_alias(botId=bot, botAliasId=alias_id)["botAliasStatus"],
                 {"Available"}, "alias", ctx)
    return {"botId": bot, "botAliasId": alias_id, "localeId": _LOCALE}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Lex refuses a turn whose fulfillment function answers with more than 50 KB and fulfils
    nothing; the same turn with a response of exactly 50 KB is fulfilled.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/quotas.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _hooked_bot(ctx)
    session = ctx.unique_name("sim2real-sess-")
    opener = lr.recognize_text(**target, sessionId=session, text="order a pizza")["sessionState"]
    assert opener["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "Topping"}, (
        f"the opening turn moved to {opener['dialogAction']!r}, expected to elicit Topping"
    )

    over = _LIMIT + 1
    got = _error(lambda: lr.recognize_text(**target, sessionId=session, text="olive",
                                           requestAttributes={"size": str(over)}))
    assert got == ("DependencyFailedException", "Invalid Lambda Response: Lambda response "
                   f"exceeds maximum size ({over} vs. 50K)"), (
        f"a {over}-byte fulfillment response was answered {got!r}"
    )
    held = lr.get_session(**target, sessionId=session)["sessionState"]
    assert (held["intent"]["state"], held["dialogAction"]) == (
        "InProgress", {"type": "ElicitSlot", "slotToElicit": "Topping"}), (
        f"after the refused turn GetSession read intent {held['intent']['state']!r} and action "
        f"{held.get('dialogAction')!r}, expected the session still eliciting Topping"
    )

    done = lr.recognize_text(**target, sessionId=session, text="olive",
                             requestAttributes={"size": str(_LIMIT)})
    state = done["sessionState"]
    assert (state["intent"]["state"],
            state["intent"]["slots"]["Topping"]["value"]["interpretedValue"]) == (
        "Fulfilled", "olive"), f"the turn at the limit ended with intent {state['intent']!r}"
    sized = done["requestAttributes"]["bytes"]
    assert sized == f"{_LIMIT:06d}", (
        f"the fulfilled turn came from a {sized}-byte function response, expected {_LIMIT} bytes"
    )
    stored = lr.get_session(**target, sessionId=session)["sessionState"]["intent"]
    assert stored["state"] == "Fulfilled", f"GetSession read intent state {stored['state']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
