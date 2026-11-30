"""code-hook-event-lists-slot-values-for-a-multi-valued-slot-even-holding-one."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-lists-slot-values-for-a-multi-valued-slot-even-holding-one"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderPizza"
_BUILD_BUDGET_S = 420

# Dialog hook: describes each filled slot it received (its shape, whether it carries a values
# list, and that list's interpreted parts) in a session attribute, then lets the bot carry on.
_FUNCTION_CODE = '''
import json

def handler(event, context):
    state = event["sessionState"]
    seen = {}
    for name, slot in (state["intent"].get("slots") or {}).items():
        if slot is None:
            continue
        seen[name] = {
            "shape": slot.get("shape"),
            "value": (slot.get("value") or {}).get("interpretedValue"),
            "has_values": "values" in slot,
            "parts": sorted(p["value"]["interpretedValue"] for p in slot.get("values") or []),
        }
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["slots"] = json.dumps(seen, sort_keys=True)
    return {"sessionState": {"dialogAction": {"type": "Delegate"},
                             "intent": state["intent"], "sessionAttributes": attrs}}
'''


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, reads=3, interval_s=2.0, budget_s=90.0):
    """Delete the function's log group until several reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent >= reads:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group still present after {budget_s}s of deletes")
        time.sleep(interval_s)


def _limit(ctx, budget_s):
    """A wait bound under what the runner leaves this check, never below a short floor."""
    left = ctx.time_left()
    return budget_s if left is None else max(20.0, min(budget_s, left - 60.0))


def _until(ctx, read, accept, what, budget_s=_BUILD_BUDGET_S):
    """Poll read() until accept(value); a Failed status or the bound raises with the value."""
    deadline = time.monotonic() + _limit(ctx, budget_s)
    while True:
        value = read()
        if accept(value):
            return value
        assert value != "Failed", f"{what} went to Failed"
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {value!r} at the end of its wait")
        time.sleep(2)


def _assumable(ctx, call, codes, what):
    """Retry call() while a role created moments ago is refused as not yet assumable."""
    deadline = time.monotonic() + _limit(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the new role was never accepted")


def _service_role(ctx, principal, stem):
    """A role only the named service principal may assume, with no permissions attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The dialog hook; its role grants nothing, so it never writes a log group."""
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    role = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("index.py", _FUNCTION_CODE)
    arn = _assumable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"],
        ("InvalidParameterValueException",), "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return name, arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until DescribeBot no longer finds it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still describes 90s after DeleteBot")


def _prompt(text):
    return {"messageGroups": [{"message": {"plainTextMessage": {"value": text}}}],
            "maxRetries": 1}


def _slot_type(lm, where, name, words):
    """A custom slot type that resolves to the listed values only."""
    return lm.create_slot_type(**where, slotTypeName=name,
                               slotTypeValues=[{"sampleValue": {"value": w}} for w in words],
                               valueSelectionSetting={"resolutionStrategy": "TopResolution"}
                               )["slotTypeId"]


def _built_bot(ctx, fn_name, fn_arn):
    """A built en_US bot: a pizza intent with a multi-valued and a single-valued slot."""
    lm, lam = ctx.client("lexv2-models"), ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-pizza-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], ("ValidationException",), "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot")
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "the new locale")
    toppings = _slot_type(lm, where, "Topping", ["olives", "onions", "peppers", "mushrooms"])
    sizes = _slot_type(lm, where, "Size", ["small", "large"])
    utterances = [{"utterance": u} for u in (
        "order a {size} pizza with {toppings}", "I want a {size} pizza with {toppings}",
        "a {size} pizza with {toppings} please", "order a pizza")]
    intent_id = lm.create_intent(**where, intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True})["intentId"]
    many = lm.create_slot(**where, intentId=intent_id, slotName="toppings", slotTypeId=toppings,
                          multipleValuesSetting={"allowMultipleValues": True},
                          valueElicitationSetting={
                              "slotConstraint": "Required",
                              "promptSpecification": _prompt("Which toppings?")})["slotId"]
    one = lm.create_slot(**where, intentId=intent_id, slotName="size", slotTypeId=sizes,
                         valueElicitationSetting={
                             "slotConstraint": "Required",
                             "promptSpecification": _prompt("Which size?")})["slotId"]
    lm.update_intent(**where, intentId=intent_id, intentName=_INTENT,
                     sampleUtterances=utterances, dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": one},
                                     {"priority": 2, "slotId": many}])
    lm.build_bot_locale(**where)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "Built", "the locale build")
    drafts, more = [], {}
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **more)
        drafts += [a["botAliasId"] for a in page["botAliasSummaries"]
                   if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        more = {"nextToken": page["nextToken"]}
    assert len(drafts) == 1, f"the bot lists {len(drafts)} aliases on DRAFT, expected 1"
    alias_id = drafts[0]
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-alias-invoke", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    hook = {"lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}
    lm.update_bot_alias(botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
                        botVersion="DRAFT", botAliasLocaleSettings={
                            _LOCALE: {"enabled": True, "codeHookSpecification": hook}})
    _until(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
           ["botAliasStatus"], lambda s: s == "Available", "the alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _hook_view(lr, target, session, text):
    """What the dialog hook reported about the slots of one turn."""
    turn = lr.recognize_text(**target, sessionId=session, text=text)
    attrs = turn["sessionState"].get("sessionAttributes") or {}
    assert "slots" in attrs, f"the turn {text!r} came back without the hook's report: {attrs!r}"
    return json.loads(attrs["slots"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dialog hook sees a values list on a multi-valued slot, even one holding a single value.

    That slot arrives as a List of its parts given one value or two; a single-valued slot has none.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-common-structures.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/multi-valued-slots.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    target = _built_bot(ctx, fn_name, fn_arn)

    two = _hook_view(lr, target, ctx.unique_name("two"), "order a large pizza with olives and onions")
    assert two.get("toppings", {}).get("shape") == "List", (
        f"the two-topping slot reached the hook as {two.get('toppings')!r}, expected shape List")
    assert two["toppings"]["has_values"] and two["toppings"]["parts"] == ["olives", "onions"], (
        f"the two-topping slot carries parts {two['toppings']['parts']!r} "
        f"(values present: {two['toppings']['has_values']!r}), expected olives and onions")
    assert two.get("size") == {"shape": "Scalar", "value": "large", "has_values": False,
                               "parts": []}, (
        f"the single-valued slot reached the hook as {two.get('size')!r}, expected a Scalar "
        f"'large' with no values list")

    single = _hook_view(lr, target, ctx.unique_name("one"), "order a small pizza with peppers")
    assert single.get("size") == {"shape": "Scalar", "value": "small", "has_values": False,
                                  "parts": []}, (
        f"the single-valued slot reached the hook as {single.get('size')!r}, expected a Scalar "
        f"'small' with no values list")
    assert single.get("toppings") == {"shape": "List", "value": "peppers", "has_values": True,
                                      "parts": ["peppers"]}, (
        f"a multi-valued slot given one topping reached the hook as {single.get('toppings')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
