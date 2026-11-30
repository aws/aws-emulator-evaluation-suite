"""fulfillment-function-runs-once-the-required-slot-is-elicited."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-function-runs-once-the-required-slot-is-elicited"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "ReserveSeats"
_SLOT = "SeatCount"
_PROMPT = "How many seats should I reserve?"
_UTTERANCES = ["reserve some seats", "I need to reserve seats", "book seats for me"]

# Counts its own invocations in a session attribute and answers with the invocation source and
# three times the slot's interpreted value, so the reply exists only if the function computed it.
_FUNCTION_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    intent = state["intent"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["calls"] = str(int(attrs.get("calls", "0")) + 1)
    slot = (intent.get("slots") or {}).get("SeatCount") or {}
    value = (slot.get("value") or {}).get("interpretedValue", "0")
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "slots": intent.get("slots"),
                       "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText",
                      "content": event["invocationSource"] + ":" + str(int(value) * 3)}],
    }
'''


def _undo(call, *gone_codes):
    """Run ``call`` at cleanup; only the resource's own not-found codes are swallowed."""

    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _deadline(ctx, cap_s):
    """A monotonic deadline of at most ``cap_s`` that never outlasts the check's own budget."""
    left = ctx.time_left()
    span = cap_s if left is None else max(20.0, min(cap_s, left - 30.0))
    return time.monotonic() + span


def _await(ctx, read, wanted, what, cap_s=240):
    """Poll ``read()`` until it returns ``wanted``; a Failed state stops the wait at once."""
    until = _deadline(ctx, cap_s)
    while True:
        seen = read()
        if seen == wanted:
            return
        assert seen != "Failed", f"{what} became Failed while waiting for {wanted!r}"
        assert time.monotonic() < until, f"{what} is {seen!r}, still not {wanted!r}"
        time.sleep(2)


def _purge_log_group(ctx, logs, name):
    """Delete ``name`` until three reads in a row find it absent, within the cleanup budget."""
    until = _deadline(ctx, 120)
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name),
                  "ResourceNotFoundException")()
        else:
            clean += 1
            if clean == 3:
                return
        assert time.monotonic() < until, f"log group {name} kept reappearing"
        time.sleep(2)


def _service_role(ctx, principal, prefix):
    """A role only ``principal`` may assume, with no permissions; deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _while_role_settles(ctx, create, what):
    """Retry ``create`` while IAM has not yet made a new role assumable (bounded, backing off)."""
    until = _deadline(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidParameterValueException", "ValidationException"):
                raise
            reason = exc.response["Error"]["Message"]
        if time.monotonic() + pause > until:
            break
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what} kept refusing the new role: {reason!r}")


def _function(ctx):
    """The check's code hook function, active and ready to invoke."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-lexfn-")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    ctx.on_cleanup(lambda: _purge_log_group(ctx, logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("hook.py", _FUNCTION_SOURCE)
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot, then wait for it to be gone so its role is deleted after it."""
    _undo(lambda: lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
          "ResourceNotFoundException")()
    until = _deadline(ctx, 60)
    while True:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < until, f"bot {bot_id} still exists after DeleteBot"
        time.sleep(2)


def _bot(ctx):
    """A built bot whose one intent needs a number slot and is fulfilled by the function."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-lexbot-")
    fn_name, fn_arn = _function(ctx)
    bot_name = ctx.unique_name("sim2real-xsvc-seats-")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda: _remove_bot(ctx, lm, bot_id))
    _await(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], "Available", "bot")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _await(ctx, lambda: lm.describe_bot_locale(**draft)["botLocaleStatus"], "NotBuilt", "locale")
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(**draft, intentName=_INTENT, sampleUtterances=utterances,
                                 fulfillmentCodeHook={"enabled": True})["intentId"]
    slot_id = lm.create_slot(**draft, intentId=intent_id, slotName=_SLOT,
                             slotTypeId="AMAZON.Number", valueElicitationSetting={
                                 "slotConstraint": "Required",
                                 "promptSpecification": {
                                     "maxRetries": 1, "allowInterrupt": True,
                                     "messageGroups": [{"message": {
                                         "plainTextMessage": {"value": _PROMPT}}}]}})["slotId"]
    lm.update_intent(**draft, intentId=intent_id, intentName=_INTENT,
                     sampleUtterances=utterances, fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}])
    lm.build_bot_locale(**draft)
    until = _deadline(ctx, 420)
    while True:
        locale = lm.describe_bot_locale(**draft)
        if locale["botLocaleStatus"] == "Built":
            break
        assert locale["botLocaleStatus"] != "Failed", (
            f"the locale build failed: {locale.get('failureReasons')!r}")
        assert time.monotonic() < until, f"the locale is {locale['botLocaleStatus']!r}, not Built"
        time.sleep(2)
    draft_aliases = []
    pages = {}
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **pages)
        draft_aliases += [a["botAliasId"] for a in page["botAliasSummaries"]
                          if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        pages = {"nextToken": page["nextToken"]}
    assert len(draft_aliases) == 1, f"the new bot has {len(draft_aliases)} DRAFT aliases, not 1"
    alias_id = draft_aliases[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    alias_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}"
    lam.add_permission(FunctionName=fn_name, StatementId="lex-draft-alias",
                       Action="lambda:InvokeFunction", Principal="lexv2.amazonaws.com",
                       SourceAccount=ctx.account, SourceArn=alias_arn)
    lm.update_bot_alias(botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
                        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {
                            "enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
                                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _await(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], "Available", "alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lex calls the fulfillment function only after the required slot is elicited and filled.

    The function sees the slot's interpreted value and FulfillmentCodeHook, and runs once.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lr = ctx.client("lexv2-runtime")
    target = _bot(ctx)
    session = ctx.unique_name("sim2real-seats-")

    asked = lr.recognize_text(**target, sessionId=session, text="reserve some seats")
    state = asked["sessionState"]
    assert state["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": _SLOT}, (
        f"the first turn's dialog action is {state['dialogAction']!r}, expected ElicitSlot of "
        f"{_SLOT!r}"
    )
    assert [m["content"] for m in asked["messages"]] == [_PROMPT], (
        f"the first turn answered {asked['messages']!r}, expected only the slot prompt"
    )
    assert "calls" not in state.get("sessionAttributes", {}), (
        f"the function ran before the slot was filled: attributes "
        f"{state.get('sessionAttributes')!r}"
    )
    assert state["intent"]["state"] == "InProgress", (
        f"with the slot still missing the intent is {state['intent']['state']!r}, not InProgress"
    )

    done = lr.recognize_text(**target, sessionId=session, text="7")
    state = done["sessionState"]
    assert [m["content"] for m in done["messages"]] == ["FulfillmentCodeHook:21"], (
        f"the filled turn answered {done['messages']!r}, expected the function's "
        f"'FulfillmentCodeHook:21'"
    )
    assert state["sessionAttributes"] == {"calls": "1"}, (
        f"after fulfillment the attributes are {state['sessionAttributes']!r}, expected one call"
    )
    assert state["intent"]["state"] == "Fulfilled", (
        f"the intent is {state['intent']['state']!r} after the function closed it"
    )
    value = state["intent"]["slots"][_SLOT]["value"]
    assert value["interpretedValue"] == "7", f"the slot holds {value!r}, expected 7"

    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert (stored["intent"]["name"], stored["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"GetSession reads intent {stored.get('intent')!r}, expected {_INTENT} Fulfilled"
    )
    assert stored["sessionAttributes"] == {"calls": "1"}, (
        f"GetSession reads attributes {stored.get('sessionAttributes')!r}, expected one call"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
