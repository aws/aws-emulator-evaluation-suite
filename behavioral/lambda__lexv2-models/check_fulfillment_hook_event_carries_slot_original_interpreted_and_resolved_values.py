"""fulfillment-hook-event-carries-slot-original-interpreted-and-resolved-values."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-event-carries-slot-original-interpreted-and-resolved-values"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"

# The function reports the slot value object it was handed back through a session attribute,
# so what Lex V2 put in the event is read from the conversation that invoked it.
_HANDLER = '''
import json


def handler(event, context):
    intent = event["sessionState"]["intent"]
    slot = (intent.get("slots") or {}).get("Size") or {}
    report = {
        "invocationSource": event.get("invocationSource"),
        "intent": intent.get("name"),
        "value": slot.get("value"),
    }
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": intent,
            "sessionAttributes": {"fromHook": json.dumps(report)},
        }
    }
'''


def _gone_ok(undo, *missing):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _until(ctx, read, ready, what, cap_s=600.0):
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


def _role(ctx, iam, service):
    """A role only ``service`` may assume, carrying no permissions; removed in cleanup."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx, fn_client, role_arn):
    """The hook function; a just-made role can be refused until IAM has propagated it."""
    name = ctx.unique_name("sim2real-xsvc-hook-")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    for attempt in range(10):
        try:
            arn = fn_client.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="hook.handler",
                Code={"ZipFile": blob.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            left = ctx.time_left()
            if left is not None and left < 120:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone_ok(lambda n=name: fn_client.delete_function(FunctionName=n),
                            "ResourceNotFoundException"))
    fn_client.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(ctx, lex, bot_id):
    """Delete the bot and wait until it is gone, so nothing it uses is removed under it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def present():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _until(ctx, present, lambda s: s is None, "the bot deletion", cap_s=150.0)


def _prompt(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}], "maxRetries": 1}


def _bot(ctx, lex, role_arn):
    """A bot whose one intent fills a Size slot from a synonym-bearing slot type, then fulfils."""
    for attempt in range(10):
        try:
            bot_id = lex.create_bot(
                botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=role_arn,
                dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
                botTags={"sim2real": CHECK},
            )["botId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            left = ctx.time_left()
            if left is not None and left < 120:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lex, b))
    _until(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s not in ("Creating",), "the bot to leave Creating")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lex.create_bot_locale(nluIntentConfidenceThreshold=0.4, **draft)
    _until(ctx, lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"],
           lambda s: s != "Creating", "the locale to leave Creating")
    type_id = lex.create_slot_type(
        slotTypeName="CoffeeSize",
        slotTypeValues=[
            {"sampleValue": {"value": "large"}, "synonyms": [{"value": "big"}]},
            {"sampleValue": {"value": "small"}, "synonyms": [{"value": "little"}]},
        ],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"}, **draft,
    )["slotTypeId"]
    utterances = [{"utterance": "I would like a coffee"},
                  {"utterance": "I would like a {Size} coffee"}]
    intent_id = lex.create_intent(intentName="BuyCoffee", sampleUtterances=utterances,
                                  fulfillmentCodeHook={"enabled": True}, **draft)["intentId"]
    slot_id = lex.create_slot(
        intentId=intent_id, slotName="Size", slotTypeId=type_id,
        valueElicitationSetting={"slotConstraint": "Required",
                                 "promptSpecification": _prompt("Which size?")},
        **draft,
    )["slotId"]
    lex.update_intent(intentId=intent_id, intentName="BuyCoffee", sampleUtterances=utterances,
                      fulfillmentCodeHook={"enabled": True},
                      slotPriorities=[{"priority": 1, "slotId": slot_id}], **draft)
    lex.build_bot_locale(**draft)
    built = _until(ctx, lambda: lex.describe_bot_locale(**draft),
                   lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
                   "the locale build")
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}")
    return bot_id


def _test_alias(lex, bot_id):
    """The draft alias every bot is created with, found by listing the bot's aliases."""
    found, token = [], None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        found += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    drafts = [a for a in found if a.get("botVersion") == "DRAFT"]
    assert len(drafts) == 1, f"expected one alias on DRAFT, found {len(drafts)} of {len(found)}"
    return drafts[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A fulfillment hook's event gives each filled slot a value object: originalValue is the
    user's span, interpretedValue and resolvedValues the slot type value that span resolves to.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    """
    iam = ctx.client("iam")
    fn = ctx.client("lambda")
    lex = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_role = _role(ctx, iam, "lambda.amazonaws.com")
    fn_name, fn_arn = _function(ctx, fn, fn_role)
    bot_role = _role(ctx, iam, "lexv2.amazonaws.com")
    bot_id = _bot(ctx, lex, bot_role)
    alias = _test_alias(lex, bot_id)
    alias_id = alias["botAliasId"]

    fn.add_permission(
        FunctionName=fn_name, StatementId="lex-alias-invoke", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _until(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
           lambda a: a["botAliasStatus"] == "Available"
           and a.get("botAliasLocaleSettings", {}).get(_LOCALE, {}).get("codeHookSpecification"),
           "the alias to carry the code hook")

    # Each spoken synonym resolves to the sample value it was declared under.
    for said, declared in (("big", "large"), ("little", "small")):
        session = ctx.unique_name("sim2real-xsvc-s-")
        answer = runtime.recognize_text(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                                        sessionId=session, text=f"I would like a {said} coffee")
        state = answer["sessionState"]
        attrs = state.get("sessionAttributes") or {}
        assert "fromHook" in attrs, (
            f"the turn {said!r} came back without the hook's attribute, so the fulfillment "
            f"function was not invoked: intent state {state['intent'].get('state')!r}, "
            f"attributes {sorted(attrs)!r}")
        report = json.loads(attrs["fromHook"])
        assert report["invocationSource"] == "FulfillmentCodeHook", (
            f"the hook was invoked as {report['invocationSource']!r}, expected FulfillmentCodeHook")
        assert report["intent"] == "BuyCoffee", f"the hook saw intent {report['intent']!r}"
        value = report["value"]
        assert isinstance(value, dict), f"the event's Size slot carried no value object: {value!r}"
        assert value.get("originalValue") == said, (
            f"originalValue in the event was {value.get('originalValue')!r}, expected the "
            f"user's own word {said!r}")
        assert value.get("interpretedValue") == declared, (
            f"interpretedValue in the event was {value.get('interpretedValue')!r}, expected "
            f"the slot type value {declared!r} that {said!r} is a synonym of")
        assert value.get("resolvedValues") == [declared], (
            f"resolvedValues in the event was {value.get('resolvedValues')!r}, expected "
            f"[{declared!r}]")
        assert state["intent"]["state"] == "Fulfilled", (
            f"the conversation ended in intent state {state['intent']['state']!r}, not the "
            "Fulfilled the hook returned")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
