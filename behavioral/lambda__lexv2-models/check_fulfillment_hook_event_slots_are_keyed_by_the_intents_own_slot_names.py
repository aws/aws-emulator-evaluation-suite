"""fulfillment-hook-event-slots-are-keyed-by-the-intents-own-slot-names."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-event-slots-are-keyed-by-the-intents-own-slot-names"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"

# The function reports the keys of the event's slots map, and which of them hold no value,
# through a session attribute of the conversation that invoked it.
_HANDLER = '''
import json


def handler(event, context):
    intent = event["sessionState"]["intent"]
    slots = intent.get("slots")
    report = {
        "intent": intent.get("name"),
        "isMap": isinstance(slots, dict),
        "keys": sorted(slots) if isinstance(slots, dict) else None,
        "empty": sorted(k for k, v in slots.items() if v is None) if isinstance(slots, dict) else None,
    }
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": intent,
            "sessionAttributes": {"slotMap": json.dumps(report)},
        }
    }
'''


def _swallow_gone(undo, *missing):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_for(ctx, read, ready, what, cap_s=600.0):
    """Re-read until ``ready`` holds, inside the check's remaining time; raise naming the last read."""
    left = ctx.time_left()
    limit = min(cap_s, max(30.0, (left if left is not None else cap_s) - 90.0))
    stop = time.monotonic() + limit
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _propagating(ctx, attempt):
    """Back off before the next try at a call a fresh role can fail; stop near the budget's end."""
    left = ctx.time_left()
    if attempt == 9 or (left is not None and left < 120):
        return False
    time.sleep(min(2 ** attempt, 15))
    return True


def _service_role(ctx, iam, principal):
    """A permissionless role ``principal`` may assume; deleted in cleanup."""
    name = ctx.unique_name("sim2real-xsvc-r-")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _hook(ctx, lam, role_arn):
    """Deploy the reporting function and wait until it is Active."""
    name = ctx.unique_name("sim2real-xsvc-slots-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("slots.py", _HANDLER)
    attempt = 0
    while True:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="slots.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if not _propagating(ctx, attempt):
                raise
            attempt += 1
    ctx.on_cleanup(_swallow_gone(lambda n=name: lam.delete_function(FunctionName=n),
                                 "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lex, bot_id):
    """Delete the bot, then wait for it to disappear before its role and function go."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def status():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _wait_for(ctx, status, lambda s: s is None, "the bot deletion", cap_s=150.0)


def _ask(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}], "maxRetries": 1}


def _slot(lex, draft, intent_id, name, type_id, constraint):
    return lex.create_slot(
        intentId=intent_id, slotName=name, slotTypeId=type_id,
        valueElicitationSetting={"slotConstraint": constraint,
                                 "promptSpecification": _ask(f"Which {name}?")},
        **draft,
    )["slotId"]


def _two_intent_bot(ctx, lex, role_arn):
    """BookRoom has a required RoomType and an optional View slot; BookCar has its own CarClass."""
    attempt = 0
    while True:
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-b-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException":
                raise
            if not _propagating(ctx, attempt):
                raise
            attempt += 1
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lex, b))
    _wait_for(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
              lambda s: s != "Creating", "the bot to leave Creating")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lex.create_bot_locale(nluIntentConfidenceThreshold=0.4, **draft)
    _wait_for(ctx, lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"],
              lambda s: s != "Creating", "the locale to leave Creating")

    def values(*words):
        return [{"sampleValue": {"value": w}} for w in words]

    room_t = lex.create_slot_type(slotTypeName="RoomKind", slotTypeValues=values("single", "double"),
                                  valueSelectionSetting={"resolutionStrategy": "TopResolution"},
                                  **draft)["slotTypeId"]
    view_t = lex.create_slot_type(slotTypeName="ViewKind", slotTypeValues=values("sea", "garden"),
                                  valueSelectionSetting={"resolutionStrategy": "TopResolution"},
                                  **draft)["slotTypeId"]
    car_t = lex.create_slot_type(slotTypeName="CarKind", slotTypeValues=values("compact", "van"),
                                 valueSelectionSetting={"resolutionStrategy": "TopResolution"},
                                 **draft)["slotTypeId"]

    room_utt = [{"utterance": "book a room"}, {"utterance": "book a {RoomType} room"},
                {"utterance": "book a {RoomType} room with a {View} view"}]
    room = lex.create_intent(intentName="BookRoom", sampleUtterances=room_utt,
                             fulfillmentCodeHook={"enabled": True}, **draft)["intentId"]
    room_slot = _slot(lex, draft, room, "RoomType", room_t, "Required")
    view_slot = _slot(lex, draft, room, "View", view_t, "Optional")
    lex.update_intent(intentId=room, intentName="BookRoom", sampleUtterances=room_utt,
                      fulfillmentCodeHook={"enabled": True},
                      slotPriorities=[{"priority": 1, "slotId": room_slot},
                                      {"priority": 2, "slotId": view_slot}], **draft)

    car_utt = [{"utterance": "rent a car"}, {"utterance": "rent a {CarClass} car"}]
    car = lex.create_intent(intentName="BookCar", sampleUtterances=car_utt,
                            fulfillmentCodeHook={"enabled": True}, **draft)["intentId"]
    car_slot = _slot(lex, draft, car, "CarClass", car_t, "Required")
    lex.update_intent(intentId=car, intentName="BookCar", sampleUtterances=car_utt,
                      fulfillmentCodeHook={"enabled": True},
                      slotPriorities=[{"priority": 1, "slotId": car_slot}], **draft)

    lex.build_bot_locale(**draft)
    done = _wait_for(ctx, lambda: lex.describe_bot_locale(**draft),
                     lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
                     "the locale build")
    assert done["botLocaleStatus"] == "Built", (
        f"the locale build ended {done['botLocaleStatus']!r}: {done.get('failureReasons')!r}")
    return bot_id


def _draft_alias(lex, bot_id):
    """The bot's own alias on DRAFT, read from the paginated alias list."""
    aliases, token = [], None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases.extend(page["botAliasSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    on_draft = [a for a in aliases if a.get("botVersion") == "DRAFT"]
    assert len(on_draft) == 1, f"expected one DRAFT alias, saw {len(on_draft)} of {len(aliases)}"
    return on_draft[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The fulfillment event's slots field is a map keyed by exactly the invoked intent's slot names:
    an unfilled optional slot is a null entry, and another intent's slots never appear.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    lex = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_name, fn_arn = _hook(ctx, lam, _service_role(ctx, iam, "lambda.amazonaws.com"))
    bot_id = _two_intent_bot(ctx, lex, _service_role(ctx, iam, "lexv2.amazonaws.com"))
    alias = _draft_alias(lex, bot_id)
    alias_id = alias["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lexv2-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _wait_for(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
              lambda a: a["botAliasStatus"] == "Available"
              and a.get("botAliasLocaleSettings", {}).get(_LOCALE, {}).get("codeHookSpecification"),
              "the alias to carry the code hook")

    turns = (
        ("book a double room", "BookRoom", ["RoomType", "View"], ["View"]),
        ("book a single room with a sea view", "BookRoom", ["RoomType", "View"], []),
        ("rent a van car", "BookCar", ["CarClass"], []),
    )
    for text, intent, keys, empty in turns:
        answer = runtime.recognize_text(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                                        sessionId=ctx.unique_name("sim2real-xsvc-t-"), text=text)
        attrs = answer["sessionState"].get("sessionAttributes") or {}
        assert "slotMap" in attrs, (
            f"{text!r} came back without the hook's attribute, so the fulfillment function was "
            f"not invoked: intent {answer['sessionState']['intent'].get('name')!r} in state "
            f"{answer['sessionState']['intent'].get('state')!r}")
        seen = json.loads(attrs["slotMap"])
        assert seen["intent"] == intent, f"{text!r} invoked the hook for {seen['intent']!r}, not {intent!r}"
        assert seen["isMap"] is True, f"for {text!r} the event's slots field was not an object: {seen!r}"
        assert seen["keys"] == keys, (
            f"for {text!r} the event's slots were keyed {seen['keys']!r}, expected exactly the "
            f"{intent} slot names {keys!r}")
        assert seen["empty"] == empty, (
            f"for {text!r} the slots holding null were {seen['empty']!r}, expected {empty!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
