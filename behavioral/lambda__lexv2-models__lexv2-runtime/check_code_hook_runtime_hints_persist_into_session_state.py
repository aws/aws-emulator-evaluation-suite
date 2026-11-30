"""code-hook-runtime-hints-persist-into-session-state."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-runtime-hints-persist-into-session-state"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BookRoom"
_UTTERANCES = ["book a room", "i need a room", "reserve a {RoomKind} room"]
_HINTS = ["penthouse", "loft"]

# The hook adds runtime hints for RoomKind only when the request asks for them, and records in a
# session attribute the runtime hints that the event it received carried.
_HOOK = r'''
import json


def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    seen = json.loads(attrs.get("seen", "[]"))
    seen.append(state.get("runtimeHints"))
    attrs["seen"] = json.dumps(seen, sort_keys=True)
    intent = dict(state.get("intent") or {})
    reply = {"sessionState": {"sessionAttributes": attrs, "intent": intent,
                              "dialogAction": {"type": "Delegate"}}}
    if event.get("invocationSource") == "FulfillmentCodeHook":
        intent["state"] = "Fulfilled"
        reply["sessionState"]["dialogAction"] = {"type": "Close"}
        return reply
    phrases = (event.get("requestAttributes") or {}).get("hint", "")
    if phrases:
        reply["sessionState"]["runtimeHints"] = {"slotHints": {intent["name"]: {"RoomKind": {
            "runtimeHintValues": [{"phrase": p} for p in phrases.split(",")]}}}}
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
    name = ctx.unique_name("sim2real-xsvc-hint-")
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
    """A built bot whose RoomKind intent calls the check's function on every dialog turn."""
    lam, lm = ctx.client("lambda"), ctx.client("lexv2-models")
    fn_role = _service_role(ctx, "lambda.amazonaws.com")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    fn = ctx.unique_name("sim2real-xsvc-hint-fn-")
    fn_arn = _first_use_of_role(ctx, lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Handler="hook.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"])
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot = _first_use_of_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-hint-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"])
    ctx.on_cleanup(lambda b=bot: _remove_bot(ctx, lm, b))
    _status_poll(lambda: lm.describe_bot(botId=bot)["botStatus"], {"Available"}, "bot", ctx)
    draft = {"botId": bot, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _status_poll(lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], {"NotBuilt"},
                 "locale", ctx)
    kind = lm.create_slot_type(
        **draft, slotTypeName="RoomKinds",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("single", "double", *_HINTS)],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(**draft, intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True},
                                 fulfillmentCodeHook={"enabled": True})["intentId"]
    slot_id = lm.create_slot(
        **draft, intentId=intent_id, slotName="RoomKind", slotTypeId=kind,
        valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
            "messageGroups": [{"message": {"plainTextMessage": {"value": "Which room?"}}}],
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Runtime hints a dialog hook returns join the session state: later turns and their hook
    events carry them though the hook does not resend them, and GetSession reads them.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _hooked_bot(ctx)
    hints = {"slotHints": {_INTENT: {"RoomKind": {
        "runtimeHintValues": [{"phrase": p} for p in _HINTS]}}}}

    hinted = ctx.unique_name("sim2real-sess-")
    first = lr.recognize_text(**target, sessionId=hinted, text="book a room",
                              requestAttributes={"hint": ",".join(_HINTS)})
    assert first["sessionState"].get("runtimeHints") == hints, (
        f"the turn whose hook added hints returned runtimeHints "
        f"{first['sessionState'].get('runtimeHints')!r}, expected {hints!r}"
    )
    assert first["sessionState"]["dialogAction"] == {"type": "ElicitSlot",
                                                      "slotToElicit": "RoomKind"}, (
        f"after the hook delegated, the bot's next action was "
        f"{first['sessionState']['dialogAction']!r}, expected to elicit RoomKind"
    )
    second = lr.recognize_text(**target, sessionId=hinted, text="double")
    state = second["sessionState"]
    assert json.loads(state["sessionAttributes"]["seen"]) == [None, hints, hints], (
        f"the hook events carried runtimeHints {state['sessionAttributes']['seen']!r}, expected "
        f"none on the first turn and the stored hints on the dialog and fulfillment events after"
    )
    assert state.get("runtimeHints") == hints, (
        f"a turn whose hook sent no hints returned runtimeHints {state.get('runtimeHints')!r}, "
        f"expected the stored {hints!r}"
    )
    assert (state["intent"]["state"],
            state["intent"]["slots"]["RoomKind"]["value"]["interpretedValue"]) == (
        "Fulfilled", "double"), f"the second turn ended with intent {state['intent']!r}"
    stored = lr.get_session(**target, sessionId=hinted)["sessionState"]
    assert stored.get("runtimeHints") == hints, (
        f"GetSession read runtimeHints {stored.get('runtimeHints')!r}, expected {hints!r}"
    )

    # Twin session on the same bot: a hook that never adds hints leaves the state without any.
    plain = ctx.unique_name("sim2real-sess-")
    lr.recognize_text(**target, sessionId=plain, text="book a room")
    other = lr.recognize_text(**target, sessionId=plain, text="double")["sessionState"]
    assert json.loads(other["sessionAttributes"]["seen"]) == [None, None, None], (
        f"hook events of a session without hints carried {other['sessionAttributes']['seen']!r}"
    )
    assert "runtimeHints" not in other, (
        f"a session no hook gave hints returned runtimeHints {other.get('runtimeHints')!r}"
    )
    assert "runtimeHints" not in lr.get_session(**target, sessionId=plain)["sessionState"], (
        "GetSession read runtimeHints on a session no hook gave any"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
