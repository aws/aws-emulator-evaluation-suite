"""code-hook-event-maps-a-single-valued-slot-as-scalar-and-a-multi-valued-slot-as-list."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-maps-a-single-valued-slot-as-scalar-and-a-multi-valued-slot-as-list"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderPie"
_SIZES = ["small", "medium", "large"]
_TOPPINGS = ["pepperoni", "mushroom", "olive", "onion"]
_UTTERANCES = [
    "I want a {Crust} pie with {Toppings}",
    "order a {Crust} pie topped with {Toppings}",
    "a {Crust} pie with {Toppings} please",
]

# The fulfillment function reports, for each slot in the event it was handed, the shape Lex
# gave it, its interpreted value and the shape and value of each listed component.
_HANDLER = '''
import json

def handler(event, context):
    intent = event["sessionState"]["intent"]
    seen = {}
    for name, slot in (intent.get("slots") or {}).items():
        if slot is None:
            seen[name] = None
            continue
        seen[name] = {
            "shape": slot.get("shape"),
            "interpreted": (slot.get("value") or {}).get("interpretedValue"),
            "has_values": "values" in slot,
            "values": [[v.get("shape"), (v.get("value") or {}).get("interpretedValue")]
                       for v in slot.get("values") or []],
        }
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "slots": intent.get("slots"),
                       "state": "Fulfilled"},
        },
        "messages": [{"contentType": "PlainText", "content": json.dumps(seen, sort_keys=True)}],
    }
'''


def _budget(ctx, cap_s: float) -> float:
    """A wait bounded by what is left of the check's own budget, never below a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 60.0))


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, budget_s=60.0):
    """Delete a function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _until(ctx, read, done, what, cap_s=240.0):
    """Poll read() until done(value); a Failed status or the deadline raises with the value."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    value = None
    while time.monotonic() < deadline:
        value = read()
        if done(value):
            return value
        assert value != "Failed", f"{what} went to Failed"
        time.sleep(2)
    raise AssertionError(f"{what} was still {value!r} when the wait ran out")


def _assumable(ctx, create, what):
    """Run create() until a newly made role is accepted, backing off for at most 10 tries."""
    pause = 1.0
    message = None
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] not in ("InvalidParameterValueException", "ValidationException"):
                raise
            message = err["Message"]
        left = ctx.time_left()
        if left is not None and left < 120:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was not accepted: {message!r}")


def _make_role(ctx, principal, label):
    """A role only the named service principal may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _make_function(ctx):
    """The fulfillment function, packaged from the handler source above."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = _make_role(ctx, "lambda.amazonaws.com", "pie-fn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-pie-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": archive.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s == "Active", f"function {name}")
    return name, arn


def _drop_bot(lm, bot_id, budget_s=60.0):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"the bot was still listed {budget_s}s after DeleteBot")


def _slot_type(lm, where, name, values):
    """A custom slot type that resolves only to the given values."""
    return lm.create_slot_type(
        slotTypeName=name, **where,
        slotTypeValues=[{"sampleValue": {"value": v}} for v in values],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]


def _required_slot(lm, where, intent_id, name, type_id, prompt, many):
    """A required slot of the intent; many=True lets it hold several values."""
    return lm.create_slot(
        slotName=name, slotTypeId=type_id, intentId=intent_id, **where,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "maxRetries": 1,
                "messageGroups": [{"message": {"plainTextMessage": {"value": prompt}}}]}},
        multipleValuesSetting={"allowMultipleValues": many})["slotId"]


def _test_alias(lm, bot_id):
    """The bot's built-in test alias, which serves the DRAFT version."""
    token = None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        for summary in page["botAliasSummaries"]:
            if summary.get("botAliasName") == "TestBotAlias":
                return summary["botAliasId"]
        token = page.get("nextToken")
        if not token:
            raise AssertionError("the new bot lists no TestBotAlias")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A code hook's event maps a single-valued slot to a Scalar shape with no values list, and a
    multi-valued slot to a List shape whose components are each Scalar.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    lam = ctx.client("lambda")

    bot_role = _make_role(ctx, "lexv2.amazonaws.com", "pie-bot")
    fn_name, fn_arn = _make_function(ctx)

    bot_name = ctx.unique_name("sim2real-xsvc-pie-bot-")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], f"bot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot")

    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "locale")

    size_type = _slot_type(lm, where, "PieSize", _SIZES)
    topping_type = _slot_type(lm, where, "PieTopping", _TOPPINGS)
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(intentName=_INTENT, **where, sampleUtterances=utterances,
                                 fulfillmentCodeHook={"enabled": True})["intentId"]
    crust_id = _required_slot(lm, where, intent_id, "Crust", size_type,
                              "What size of pie?", False)
    toppings_id = _required_slot(lm, where, intent_id, "Toppings", topping_type,
                                 "Which toppings?", True)
    lm.update_intent(intentId=intent_id, intentName=_INTENT, **where,
                     sampleUtterances=utterances, fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": crust_id},
                                     {"priority": 2, "slotId": toppings_id}])
    lm.build_bot_locale(**where)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "Built", "locale build", cap_s=420.0)

    alias_id = _test_alias(lm, bot_id)
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], lambda s: s == "Available", "alias")

    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    session = ctx.unique_name("pie-")
    turn = lr.recognize_text(**target, sessionId=session,
                             text="I want a large pie with pepperoni and mushroom")
    contents = [m.get("content") for m in turn.get("messages", [])]
    assert len(contents) == 1, f"the fulfilled turn returned messages {contents!r}, expected one"
    seen = json.loads(contents[0])

    assert set(seen) == {"Crust", "Toppings"}, (
        f"the hook's event carried slots {sorted(seen)!r}, expected Crust and Toppings")
    crust = seen["Crust"]
    assert crust == {"shape": "Scalar", "interpreted": "large", "has_values": False,
                     "values": []}, (
        f"the single-valued slot reached the hook as {crust!r}, expected shape Scalar, "
        f"interpreted 'large' and no values list")
    toppings = seen["Toppings"]
    assert toppings["shape"] == "List" and toppings["has_values"], (
        f"the multi-valued slot reached the hook as {toppings!r}, expected shape List with values")
    assert sorted(toppings["values"]) == [["Scalar", "mushroom"], ["Scalar", "pepperoni"]], (
        f"the multi-valued slot's components were {toppings['values']!r}, expected two Scalar "
        f"components 'pepperoni' and 'mushroom'")

    stored = lr.get_session(**target, sessionId=session)["sessionState"]["intent"]
    assert (stored["name"], stored["state"]) == (_INTENT, "Fulfilled"), (
        f"GetSession reads intent {stored.get('name')!r} in state {stored.get('state')!r}, "
        f"expected {_INTENT!r} Fulfilled by the hook")
    slots = stored.get("slots") or {}
    stored_crust = slots.get("Crust") or {}
    assert (stored_crust.get("value") or {}).get("interpretedValue") == "large" and (
        "values" not in stored_crust), (
        f"the stored single-valued slot is {stored_crust!r}, expected one value 'large' and "
        f"no values list")
    stored_toppings = sorted(v["value"]["interpretedValue"]
                             for v in (slots.get("Toppings") or {}).get("values") or [])
    assert stored_toppings == ["mushroom", "pepperoni"], (
        f"the stored multi-valued slot holds {stored_toppings!r}, expected mushroom and pepperoni")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
