"""multi-valued-slot-reaches-the-fulfillment-hook-as-a-list-of-scalar-values."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multi-valued-slot-reaches-the-fulfillment-hook-as-a-list-of-scalar-values"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"

# The hook hands back, as a session attribute, the slots exactly as its event carried them.
_HOOK = '''
import json


def handler(event, context):
    intent = event["sessionState"]["intent"]
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "state": "Fulfilled"},
            "sessionAttributes": {
                "eventSlots": json.dumps(intent.get("slots") or {}),
                "eventSource": event.get("invocationSource", ""),
            },
        },
    }
'''


def _gone_ok(undo, *absent_codes):
    """Cleanup calling undo(); a delete fails loudly unless AWS says the resource is absent."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _window(ctx, cap_s, floor_s=20.0):
    """A wait bound: cap_s, cut to what the check has left, never under floor_s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 40.0))


def _settle(ctx, read, goal, what, cap_s=240.0):
    """Read until read() lands in goal; a Failed status or the deadline raises with the last value."""
    stop = time.monotonic() + _window(ctx, cap_s)
    while True:
        value = read()
        if value in goal:
            return value
        assert value != "Failed", f"{what} went to Failed while waiting for {sorted(goal)}"
        if time.monotonic() > stop:
            raise AssertionError(f"{what} stayed {value!r}; wanted one of {sorted(goal)}")
        time.sleep(2)


def _while_role_settles(ctx, call, codes, what):
    """Run call(), retrying with backoff while a role it was handed is still propagating."""
    stop = time.monotonic() + _window(ctx, 90.0)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the new role was still not usable after 10 attempts")


def _service_role(ctx, principal, prefix, actions=()):
    """A tagged role only principal may assume, with an inline grant of actions if any."""
    iam = ctx.client("iam")
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    if actions:
        grant = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": list(actions), "Resource": "*"}]}
        iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps(grant))
        ctx.on_cleanup(_gone_ok(
            lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _hook_function(ctx):
    """The code hook: a function whose role grants nothing, so it never writes a log group."""
    lam = ctx.client("lambda")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-hookrole-")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    name = ctx.unique_name("sim2real-xsvc-hook-")
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], ("InvalidParameterValueException",), "hook")
    ctx.on_cleanup(_gone_ok(lambda n=name: lam.delete_function(FunctionName=n),
                            "ResourceNotFoundException"))
    _settle(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
            {"Active"}, "hook function state", cap_s=120.0)
    return name, arn


def _drop_bot(ctx, models, bot_id):
    """Delete the bot and read until it is gone, so the roles it uses outlive it."""
    models.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    stop = time.monotonic() + _window(ctx, 90.0)
    while True:
        try:
            models.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the bot was still described after DeleteBot")
        time.sleep(2)


def _new_bot(ctx, locale_extra):
    """A bot with one DRAFT en_US locale, created with locale_extra and deleted at cleanup."""
    models = ctx.client("lexv2-models")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-botrole-",
                             ("polly:SynthesizeSpeech",))
    bot_name = ctx.unique_name("sim2real-xsvc-bot-")
    bot_id = _while_role_settles(ctx, lambda: models.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"],
        ("ValidationException",), "bot")
    ctx.on_cleanup(_gone_ok(lambda b=bot_id: _drop_bot(ctx, models, b),
                            "ResourceNotFoundException"))
    _settle(ctx, lambda: models.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    models.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                             nluIntentConfidenceThreshold=0.4, **locale_extra)
    _settle(ctx, lambda: models.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"NotBuilt"}, "locale")
    return bot_id


def _build(ctx, bot_id):
    """Build the DRAFT locale and wait for Built."""
    models = ctx.client("lexv2-models")
    models.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _settle(ctx, lambda: models.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"Built"}, "locale build", cap_s=420.0)


def _wire_hook(ctx, bot_id, fn_name, fn_arn):
    """Point the bot's DRAFT alias at the hook; only that alias may invoke the function."""
    models = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    drafts, token = [], None
    while True:
        page = models.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [s for s in page["botAliasSummaries"] if s.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"a new bot lists {len(drafts)} DRAFT aliases, expected 1"
    alias = models.describe_bot_alias(botId=bot_id, botAliasId=drafts[0]["botAliasId"])
    alias_id = alias["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    models.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {
            "enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: models.describe_bot_alias(
        botId=bot_id, botAliasId=alias_id)["botAliasStatus"], {"Available"}, "alias")
    return alias_id


def _pizza_bot(ctx):
    """A built bot whose intent fills a single-valued Crust and a multi-valued Toppings slot."""
    models = ctx.client("lexv2-models")
    bot_id = _new_bot(ctx, {})
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}

    def custom_type(type_name, values):
        return models.create_slot_type(
            slotTypeName=type_name, **where,
            slotTypeValues=[{"sampleValue": {"value": v}} for v in values],
            valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]

    crust_type = custom_type("CrustKind", ["thin", "deep dish"])
    topping_type = custom_type("ToppingKind", ["basil", "onion", "peppers", "tomato"])
    intent_id = models.create_intent(intentName="BuildPizza", **where,
                                     sampleUtterances=[{"utterance": "build me a pizza"}],
                                     fulfillmentCodeHook={"enabled": True})["intentId"]
    crust = models.create_slot(
        slotName="Crust", slotTypeId=crust_type, intentId=intent_id, **where,
        valueElicitationSetting={"slotConstraint": "Optional"})["slotId"]
    toppings = models.create_slot(
        slotName="Toppings", slotTypeId=topping_type, intentId=intent_id, **where,
        valueElicitationSetting={"slotConstraint": "Optional"},
        multipleValuesSetting={"allowMultipleValues": True})["slotId"]
    models.update_intent(
        intentId=intent_id, intentName="BuildPizza", **where,
        sampleUtterances=[{"utterance": u} for u in (
            "build me a {Crust} pizza with {Toppings}", "a {Crust} pizza topped with {Toppings}",
            "build me a pizza with {Toppings}")],
        slotPriorities=[{"priority": 1, "slotId": crust}, {"priority": 2, "slotId": toppings}],
        fulfillmentCodeHook={"enabled": True})
    _build(ctx, bot_id)
    return bot_id


def _hook_view(turn):
    """The slots and invocation source the hook reported back for one turn."""
    attrs = turn["sessionState"].get("sessionAttributes") or {}
    assert "eventSlots" in attrs, (
        f"the turn carries no hook report; session attributes are {sorted(attrs)!r} and the "
        f"intent is {turn['sessionState'].get('intent', {}).get('name')!r}")
    return json.loads(attrs["eventSlots"]), attrs["eventSource"]


def _parts(slot):
    """(shape, interpretedValue) of each component of a multi-valued slot, sorted."""
    return sorted((v["shape"], v["value"]["interpretedValue"]) for v in slot["values"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A multi-valued slot reaches the Lambda hook as shape List with one Scalar per value, while
    a single-valued slot in the same event stays a Scalar with no values list.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/multi-valued-slots.html
    """
    runtime = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id = _pizza_bot(ctx)
    alias_id = _wire_hook(ctx, bot_id, fn_name, fn_arn)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    two = runtime.recognize_text(**target, sessionId=ctx.unique_name("sim2real-a-"),
                                 text="build me a thin pizza with basil and onion")
    slots, source = _hook_view(two)
    assert source == "FulfillmentCodeHook", f"the hook ran as {source!r}, not fulfillment"
    assert sorted(slots) == ["Crust", "Toppings"], f"the hook saw slots {sorted(slots)!r}"
    toppings = slots["Toppings"]
    assert toppings["shape"] == "List", f"the multi-valued slot arrived as {toppings!r}"
    assert _parts(toppings) == [("Scalar", "basil"), ("Scalar", "onion")], (
        f"the multi-valued slot's components were {_parts(toppings)!r}, expected Scalar basil "
        f"and Scalar onion")
    phrase = toppings["value"]["originalValue"]
    assert "basil" in phrase and "onion" in phrase, (
        f"the list slot's own value was {toppings['value']!r}, expected both toppings in it")
    crust = slots["Crust"]
    assert (crust["shape"], crust["value"]["interpretedValue"]) == ("Scalar", "thin"), (
        f"the single-valued slot arrived as {crust!r}, expected Scalar thin")
    assert "values" not in crust, f"the single-valued slot carried a values list: {crust!r}"

    # One spoken value still arrives as a list, holding exactly one component.
    one = runtime.recognize_text(**target, sessionId=ctx.unique_name("sim2real-b-"),
                                 text="build me a pizza with tomato")
    slots, _ = _hook_view(one)
    assert slots["Toppings"]["shape"] == "List", f"one value arrived as {slots['Toppings']!r}"
    assert _parts(slots["Toppings"]) == [("Scalar", "tomato")], (
        f"one value's components were {_parts(slots['Toppings'])!r}, expected Scalar tomato")
    assert slots.get("Crust") is None, f"an unfilled Crust reached the hook as {slots['Crust']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
