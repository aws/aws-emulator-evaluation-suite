"""code-hook-elicited-slot-hands-the-next-step-back-to-the-function."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-elicited-slot-hands-the-next-step-back-to-the-function"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "ShipParcel"
_UTTERANCES = ["ship a parcel", "send a package", "ship it {Speed}"]

# The hook logs, per invocation, its source, the filled slots and the next step Lex proposed. When
# the request asks it to steer and Wrap is empty it elicits Wrap itself; otherwise it delegates.
_HOOK = r'''
import json


def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    intent = dict(state.get("intent") or {})
    filled = sorted(k for k, v in (intent.get("slots") or {}).items() if v)
    action = (event.get("proposedNextState") or {}).get("dialogAction") or {}
    proposed = ":".join(x for x in (action.get("type"), action.get("slotToElicit")) if x) or "-"
    log = json.loads(attrs.get("log", "[]"))
    log.append("|".join([event["invocationSource"], ",".join(filled), proposed]))
    attrs["log"] = json.dumps(log)
    reply = {"sessionState": {"sessionAttributes": attrs, "intent": intent,
                              "dialogAction": {"type": "Delegate"}}}
    if event["invocationSource"] == "FulfillmentCodeHook":
        intent["state"] = "Fulfilled"
        reply["sessionState"]["dialogAction"] = {"type": "Close"}
    elif (event.get("requestAttributes") or {}).get("steer") and "Wrap" not in filled:
        reply["sessionState"]["dialogAction"] = {"type": "ElicitSlot", "slotToElicit": "Wrap"}
    return reply
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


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
    name = ctx.unique_name("sim2real-xsvc-steer-")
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
    """A built bot whose two-slot intent calls the check's function on every dialog turn."""
    lam, lm = ctx.client("lambda"), ctx.client("lexv2-models")
    fn_role = _service_role(ctx, "lambda.amazonaws.com")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    fn = ctx.unique_name("sim2real-xsvc-steer-fn-")
    fn_arn = _first_use_of_role(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="hook.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"])
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot = _first_use_of_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-steer-bot-"), roleArn=bot_role,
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
    slot_ids = []
    for slot, values, prompt in (("Speed", ("standard", "express"), "How fast?"),
                                 ("Wrap", ("box", "envelope"), "Box or envelope?")):
        kind = lm.create_slot_type(
            **draft, slotTypeName=f"{slot}Choices",
            slotTypeValues=[{"sampleValue": {"value": v}} for v in values],
            valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
        slot_ids.append(lm.create_slot(
            **draft, intentId=intent_id, slotName=slot, slotTypeId=kind,
            valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": prompt}}}],
                "maxRetries": 1}})["slotId"])
    lm.update_intent(**draft, intentId=intent_id, intentName=_INTENT,
                     sampleUtterances=utterances, dialogCodeHook={"enabled": True},
                     fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": n + 1, "slotId": s}
                                     for n, s in enumerate(slot_ids)])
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """After a slot the dialog hook elicited is captured, Lex invokes the hook again to decide the
    next step instead of resuming its own slot order, unlike a slot Lex elicited itself.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _hooked_bot(ctx)

    steered = ctx.unique_name("sim2real-sess-")
    first = lr.recognize_text(**target, sessionId=steered, text="ship a parcel",
                              requestAttributes={"steer": "1"})["sessionState"]
    assert first["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "Wrap"}, (
        f"after the hook elicited Wrap the bot's next action was {first['dialogAction']!r}, "
        f"expected the hook's ElicitSlot Wrap over the higher-priority Speed"
    )
    assert json.loads(first["sessionAttributes"]["log"]) == [
        "DialogCodeHook||ElicitSlot:Speed"], (
        f"the first hook event logged {first['sessionAttributes']['log']!r}, expected Lex to "
        f"propose eliciting Speed"
    )
    second = lr.recognize_text(**target, sessionId=steered, text="envelope")["sessionState"]
    assert json.loads(second["sessionAttributes"]["log"]) == [
        "DialogCodeHook||ElicitSlot:Speed", "DialogCodeHook|Wrap|-",
        "FulfillmentCodeHook|Wrap|-"], (
        f"the hook events logged {second['sessionAttributes']['log']!r}, expected a dialog "
        f"invocation with Wrap captured and no proposed next step, then fulfillment"
    )
    # The hook delegated with no step proposed, so Lex did not go back to eliciting Speed.
    stored = lr.get_session(**target, sessionId=steered)["sessionState"]["intent"]
    assert (stored["state"], stored["slots"].get("Speed"),
            stored["slots"]["Wrap"]["value"]["interpretedValue"]) == (
        "Fulfilled", None, "envelope"), (
        f"GetSession read intent {stored!r}, expected Fulfilled with Wrap=envelope and Speed "
        f"never elicited"
    )

    # Twin session: a slot Lex elicits itself comes back to the hook with Lex's next step.
    plain = ctx.unique_name("sim2real-sess-")
    opener = lr.recognize_text(**target, sessionId=plain, text="ship a parcel")["sessionState"]
    assert opener["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "Speed"}, (
        f"a delegating hook left the next action {opener['dialogAction']!r}, expected Speed"
    )
    after = lr.recognize_text(**target, sessionId=plain, text="express")["sessionState"]
    assert json.loads(after["sessionAttributes"]["log"]) == [
        "DialogCodeHook||ElicitSlot:Speed", "DialogCodeHook|Speed|ElicitSlot:Wrap"], (
        f"the hook events logged {after['sessionAttributes']['log']!r}, expected Lex to propose "
        f"eliciting Wrap once Speed was captured"
    )
    assert (after["dialogAction"], after["intent"]["state"]) == (
        {"type": "ElicitSlot", "slotToElicit": "Wrap"}, "InProgress"), (
        f"after Lex's own slot was captured the bot moved to {after['dialogAction']!r} with the "
        f"intent {after['intent']['state']!r}, expected to elicit Wrap next"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
