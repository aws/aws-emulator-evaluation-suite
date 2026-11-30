"""optional-slot-fills-at-intent-elicitation-or-from-the-dialog-hook."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "optional-slot-fills-at-intent-elicitation-or-from-the-dialog-hook"
GROUP = "code-hook-dialog-state"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderTea"

# The dialog hook hands Lex back the slots it received and delegates. When the caller asked for
# it through the session attribute "addSweetener", it also fills the optional Sweetener slot.
_FUNCTION_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    slots = dict(state["intent"].get("slots") or {})
    wanted = attrs.get("addSweetener")
    if wanted and slots.get("Size") and not slots.get("Sweetener"):
        slots["Sweetener"] = {"value": {"originalValue": wanted, "interpretedValue": wanted,
                                        "resolvedValues": [wanted]}}
        attrs["hookFilled"] = wanted
    return {
        "sessionState": {
            "dialogAction": {"type": "Delegate"},
            "intent": {"name": state["intent"]["name"], "slots": slots, "state": "InProgress"},
            "sessionAttributes": attrs,
        }
    }
'''


def _teardown(undo, *gone_codes):
    """Run undo(); only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _budget(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 45.0))


def _until(ctx, read, ok, what, cap=240.0):
    """Poll read() until ok(value) holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _assumable(ctx, make, what):
    """Retry make() while IAM has not yet made a new role assumable; at most 10 attempts."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return make()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was never accepted: {last!r}")


def _service_role(ctx, principal, prefix):
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx, lam):
    """The dialog hook function. Its role grants nothing, so it never writes a log group."""
    role = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-teahook-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("tea.py", _FUNCTION_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-teahook-")
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="tea.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s != "Pending", "the function to leave Pending")
    return name, arn


def _remove_bot(lm, bot_id):
    """Delete the bot and wait until it is gone, so the role it uses outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still listed 45 s after DeleteBot")


def _slot_type(lm, bot_id, name, values):
    return lm.create_slot_type(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, slotTypeName=name,
        slotTypeValues=[{"sampleValue": {"value": v}} for v in values],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]


def _slot(lm, bot_id, intent_id, name, type_id, constraint, question):
    prompt = {"messageGroups": [{"message": {"plainTextMessage": {"value": question}}}],
              "maxRetries": 1, "allowInterrupt": True}
    return lm.create_slot(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentId=intent_id, slotName=name,
        slotTypeId=type_id,
        valueElicitationSetting={"slotConstraint": constraint,
                                 "promptSpecification": prompt})["slotId"]


def _bot(ctx, lm, lam, fn_name, fn_arn):
    """A built bot: one intent with a required Size and an optional Sweetener, dialog hook on."""
    role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-teabot-")
    bot_name = ctx.unique_name("sim2real-xsvc-teabot-")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot to become Available")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)

    def locale():
        return lm.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                      localeId=_LOCALE)["botLocaleStatus"]

    _until(ctx, locale, lambda s: s == "NotBuilt", "the locale to be created")
    size_type = _slot_type(lm, bot_id, "TeaSize", ["small", "large"])
    sweet_type = _slot_type(lm, bot_id, "TeaSweetener", ["honey", "sugar"])
    utterances = [{"utterance": "I want a {Size} tea"},
                  {"utterance": "I want a {Size} tea with {Sweetener}"},
                  {"utterance": "I want a tea"}]
    intent_id = lm.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentName=_INTENT,
        sampleUtterances=utterances, dialogCodeHook={"enabled": True})["intentId"]
    size_id = _slot(lm, bot_id, intent_id, "Size", size_type, "Required", "Which size?")
    sweet_id = _slot(lm, bot_id, intent_id, "Sweetener", sweet_type, "Optional",
                     "Any sweetener?")
    lm.update_intent(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE, intentId=intent_id,
        intentName=_INTENT, sampleUtterances=utterances, dialogCodeHook={"enabled": True},
        slotPriorities=[{"priority": 1, "slotId": size_id}, {"priority": 2, "slotId": sweet_id}])
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    built = _until(ctx, locale, lambda s: s in ("Built", "Failed"), "the locale build", cap=420.0)
    assert built == "Built", f"the locale build ended {built!r}, expected 'Built'"

    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += page["botAliasSummaries"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"a new bot listed {len(aliases)} aliases, expected its draft alias"
    alias_id, alias_name = aliases[0]["botAliasId"], aliases[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
           lambda s: s == "Available", "the alias to become Available")
    return bot_id, alias_id


def _value(state, slot):
    """The slot's interpretedValue, or None when the slot holds nothing."""
    held = (state["intent"].get("slots") or {}).get(slot) or {}
    return (held.get("value") or {}).get("interpretedValue")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An optional slot fills from the utterance that elicits the intent or from dialog state a
    hook returns; Lex never elicits it, so a dialog without either closes with it empty.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lam = ctx.client("lambda")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx, lam)
    bot_id, alias_id = _bot(ctx, lm, lam, fn_name, fn_arn)
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    first = ctx.unique_name("s")
    direct = lr.recognize_text(**where, sessionId=first, text="I want a large tea with honey")
    got = (_value(direct["sessionState"], "Size"), _value(direct["sessionState"], "Sweetener"))
    assert got == ("large", "honey"), (
        f"the eliciting utterance filled Size, Sweetener = {got!r}, expected ('large', 'honey')"
    )

    second = ctx.unique_name("s")
    asked = lr.recognize_text(**where, sessionId=second, text="I want a tea")
    action = asked["sessionState"]["dialogAction"]
    assert (action["type"], action.get("slotToElicit")) == ("ElicitSlot", "Size"), (
        f"with no size given the bot answered {action!r}, expected to elicit Size"
    )
    answered = lr.recognize_text(**where, sessionId=second, text="large")
    state = answered["sessionState"]
    got = (_value(state, "Size"), _value(state, "Sweetener"))
    assert got == ("large", None), (
        f"answering the Size prompt left Size, Sweetener = {got!r}, expected ('large', None)"
    )
    finish = (state["dialogAction"]["type"], state["intent"]["state"])
    assert finish == ("Close", "ReadyForFulfillment"), (
        f"once the required slot filled the turn ended {finish!r}, expected "
        "('Close', 'ReadyForFulfillment'): the optional slot is never elicited"
    )

    third = ctx.unique_name("s")
    hooked = lr.recognize_text(**where, sessionId=third, text="I want a large tea",
                               sessionState={"sessionAttributes": {"addSweetener": "sugar"}})
    got = (_value(hooked["sessionState"], "Size"), _value(hooked["sessionState"], "Sweetener"))
    assert got == ("large", "sugar"), (
        f"after the hook set Sweetener the turn reports Size, Sweetener = {got!r}, "
        "expected ('large', 'sugar')"
    )
    assert hooked["sessionState"]["sessionAttributes"].get("hookFilled") == "sugar", (
        f"the turn's attributes are {hooked['sessionState']['sessionAttributes']!r}, "
        "expected the hook's hookFilled='sugar'"
    )
    stored = lr.get_session(**where, sessionId=third)["sessionState"]
    assert _value(stored, "Sweetener") == "sugar", (
        f"GetSession reads Sweetener {_value(stored, 'Sweetener')!r}, expected the hook's 'sugar'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
