"""fulfillment-hook-sees-list-shape-for-multi-valued-slot-and-scalar-otherwise."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fulfillment-hook-sees-list-shape-for-multi-valued-slot-and-scalar-otherwise"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderFlatbread"
_BASES = ["thin", "thick"]
_EXTRAS = ["olive", "onion", "mushroom", "pepper"]

# The hook reports, per slot it was handed, the shape and each component value's shape and
# interpreted value. Slot value case is not guaranteed, so values are lowered.
_HOOK = '''
import json

def _view(slot):
    if slot is None:
        return None
    parts = [[p.get("shape"), (p.get("value") or {}).get("interpretedValue", "").lower()]
             for p in slot.get("values") or []]
    return {"shape": slot.get("shape"), "parts": sorted(parts) if "values" in slot else None,
            "value": (slot.get("value") or {}).get("interpretedValue", "").lower()}

def handler(event, context):
    intent = event["sessionState"]["intent"]
    seen = {"source": event.get("invocationSource"),
            "slots": {k: _view(v) for k, v in (intent.get("slots") or {}).items()}}
    report = json.dumps(seen, sort_keys=True)
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "slots": intent.get("slots"), "state": "Fulfilled"},
            "sessionAttributes": {"hookSaw": report},
        },
        "messages": [{"contentType": "PlainText", "content": report}],
    }
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, done, label, cap_s=300.0):
    """Poll read() until done(value); raise naming the last value once the budget is spent."""
    deadline = time.monotonic() + max(5.0, min(cap_s, _time_left(ctx) - 60.0))
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {value!r} when the wait ran out")
        time.sleep(2)
        value = read()
    return value


def _while_role_settles(ctx, call, label):
    """Run call() while a just-created role is not yet usable; bounded attempts with backoff."""
    pause, last = 1.0, None
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        if _time_left(ctx) < pause + 60:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{label}: the new role was never accepted: {last!r}")


def _service_role(ctx, principal, stem):
    """A role only the given service may assume, with no permissions; deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _hook_function(ctx):
    """The fulfillment function; without log permissions it leaves no log group behind."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "fbfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("flatbread.py", _HOOK)
    name = ctx.unique_name("sim2real-xsvc-fbhook-")
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="flatbread.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(ctx, lm, bot_id):
    """Delete the bot and wait until it reads as not found, so its role outlives it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described 50s after DeleteBot")


def _prompt(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "maxRetries": 1, "allowInterrupt": True}


def _slot_type(lm, bot_id, name, words):
    return lm.create_slot_type(
        slotTypeName=name, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        slotTypeValues=[{"sampleValue": {"value": w}} for w in words],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]


def _bot(ctx, fn_name, fn_arn):
    """A built bot whose intent has a scalar base slot and a multi-valued extras slot."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "fbbot")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-fb-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot status")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s == "NotBuilt", "locale status")
    base_type = _slot_type(lm, bot_id, "BaseKind", _BASES)
    extra_type = _slot_type(lm, bot_id, "ExtraKind", _EXTRAS)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    intent_id = lm.create_intent(intentName=_INTENT, **where,
                                 sampleUtterances=[{"utterance": "order a flatbread"}])["intentId"]
    base = lm.create_slot(
        slotName="base", slotTypeId=base_type, intentId=intent_id, **where,
        valueElicitationSetting={"slotConstraint": "Required",
                                 "promptSpecification": _prompt("Thin or thick base?")})["slotId"]
    extras = lm.create_slot(
        slotName="extras", slotTypeId=extra_type, intentId=intent_id, **where,
        multipleValuesSetting={"allowMultipleValues": True},
        valueElicitationSetting={"slotConstraint": "Required",
                                 "promptSpecification": _prompt("Which extras?")})["slotId"]
    lm.update_intent(
        intentId=intent_id, intentName=_INTENT, **where,
        sampleUtterances=[{"utterance": u} for u in (
            "order a flatbread", "I want a {base} flatbread with {extras}",
            "a {base} flatbread with {extras} please", "{base} flatbread with {extras}")],
        slotPriorities=[{"priority": 1, "slotId": base}, {"priority": 2, "slotId": extras}],
        fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(**where)
    built = _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
                   lambda s: s in ("Built", "Failed"), "locale build", cap_s=420.0)
    assert built == "Built", f"the locale build ended {built!r}, expected 'Built'"
    aliases, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        aliases += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(aliases) == 1, f"expected one alias on the DRAFT version, found {len(aliases)}"
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=aliases[0]["botAliasId"])
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-alias-invoke", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/"
                  f"{alias['botAliasId']}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"], botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"])["botAliasStatus"],
        lambda s: s == "Available", "alias status")
    return {"botId": bot_id, "botAliasId": alias["botAliasId"], "localeId": _LOCALE}


def _turn(ctx, lr, target, text):
    """One fulfilled turn: what the hook reported and what Lex then stored for the session."""
    session = ctx.unique_name("sim2real-fbs-")
    answer = lr.recognize_text(**target, sessionId=session, text=text)
    state = answer["sessionState"]
    assert (state["intent"]["name"], state["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"{text!r} ended in intent {state['intent']!r}, expected {_INTENT} Fulfilled")
    contents = [m["content"] for m in answer.get("messages", [])]
    assert len(contents) == 1, f"{text!r} returned messages {contents!r}, expected the hook's one"
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert stored["sessionAttributes"].get("hookSaw") == contents[0], (
        f"the session stored hookSaw {stored['sessionAttributes'].get('hookSaw')!r}, expected "
        f"the hook's own report {contents[0]!r}")
    return json.loads(contents[0]), stored


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A fulfillment function is handed a multi-valued slot as shape List of Scalar values,
    even with one value, and a single-valued slot as shape Scalar with no values list.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/multi-valued-slots.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _hook_function(ctx)
    target = _bot(ctx, fn_name, fn_arn)

    seen, stored = _turn(ctx, lr, target, "I want a thin flatbread with olive and mushroom")
    assert seen["source"] == "FulfillmentCodeHook", (
        f"the hook ran as {seen['source']!r}, expected FulfillmentCodeHook")
    assert seen["slots"]["extras"]["shape"] == "List", (
        f"the hook saw the two-value extras slot as {seen['slots']['extras']!r}, expected List")
    assert seen["slots"]["extras"]["parts"] == [["Scalar", "mushroom"], ["Scalar", "olive"]], (
        f"the extras values reached the hook as {seen['slots']['extras']['parts']!r}, expected "
        f"Scalar mushroom and Scalar olive")
    assert seen["slots"]["base"] == {"shape": "Scalar", "parts": None, "value": "thin"}, (
        f"the hook saw the base slot as {seen['slots']['base']!r}, expected Scalar 'thin' with "
        f"no values list")
    kept = stored["intent"]["slots"]["extras"]
    assert kept["shape"] == "List" and len(kept["values"]) == 2, (
        f"GetSession kept the extras slot as {kept!r}, expected a List of the two values")

    single, _ = _turn(ctx, lr, target, "I want a thick flatbread with onion")
    one = single["slots"]["extras"]
    assert (one["shape"], one["parts"]) == ("List", [["Scalar", "onion"]]), (
        f"one extra reached the hook as {single['slots']['extras']!r}, expected a List holding "
        f"one Scalar 'onion'")
    assert single["slots"]["base"] == {"shape": "Scalar", "parts": None, "value": "thick"}, (
        f"the hook saw the base slot as {single['slots']['base']!r}, expected Scalar 'thick'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
