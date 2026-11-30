"""dialog-code-hook-is-withheld-from-an-intent-that-disables-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-code-hook-is-withheld-from-an-intent-that-disables-it"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_BUILD_BUDGET_S = 420
_HOOKED = ("TrackParcel", ["track my parcel", "where is my parcel", "track a package"])
_PLAIN = ("ReturnParcel", ["return my parcel", "send a parcel back", "return a package"])
_BOTH = "DialogCodeHook,FulfillmentCodeHook"

# One function for both hooks: it appends the invocation source of every call to a session
# attribute, lets the dialog stage carry on, and closes the intent at fulfillment.
_FUNCTION_CODE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    trail = [s for s in attrs.get("sources", "").split(",") if s]
    trail.append(event["invocationSource"])
    attrs["sources"] = ",".join(trail)
    if event["invocationSource"] == "DialogCodeHook":
        return {"sessionState": {"dialogAction": {"type": "Delegate"},
                                 "intent": state["intent"], "sessionAttributes": attrs}}
    return {"sessionState": {"dialogAction": {"type": "Close"},
                             "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
                             "sessionAttributes": attrs},
            "messages": [{"contentType": "PlainText", "content": "closed"}]}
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


def _intent_spec(spec, dialog_hook):
    name, phrases = spec
    return {"intentName": name, "sampleUtterances": [{"utterance": p} for p in phrases],
            "dialogCodeHook": {"enabled": dialog_hook}, "fulfillmentCodeHook": {"enabled": True}}


def _build(ctx, lm, where):
    lm.build_bot_locale(**where)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "Built", "the locale build")


def _built_bot(ctx, fn_name, fn_arn):
    """A built en_US bot: one intent with the dialog hook on, one with it off; both fulfil."""
    lm, lam = ctx.client("lexv2-models"), ctx.client("lambda")
    role = _service_role(ctx, "lexv2.amazonaws.com", "bot")
    bot_id = _assumable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-parcel-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], ("ValidationException",), "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "the bot")
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "the new locale")
    lm.create_intent(**where, **_intent_spec(_HOOKED, True))
    plain_id = lm.create_intent(**where, **_intent_spec(_PLAIN, False))["intentId"]
    _build(ctx, lm, where)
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
    return where, plain_id, {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _sources(ctx, lr, target, text):
    """The invocation sources the function recorded over one fulfilled turn."""
    turn = lr.recognize_text(**target, sessionId=ctx.unique_name("turn"), text=text)
    state = turn["sessionState"]
    assert state["intent"]["state"] == "Fulfilled", (
        f"{text!r} ended in intent state {state['intent'].get('state')!r}, expected Fulfilled")
    return (state.get("sessionAttributes") or {}).get("sources")


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The function is invoked as DialogCodeHook only for intents whose dialog hook is enabled.

    An intent with it off reaches the function only at fulfillment, until the hook is enabled.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    lr, lm = ctx.client("lexv2-runtime"), ctx.client("lexv2-models")
    fn_name, fn_arn = _function(ctx)
    where, plain_id, target = _built_bot(ctx, fn_name, fn_arn)

    hooked = _sources(ctx, lr, target, _HOOKED[1][0])
    assert hooked == _BOTH, (
        f"the intent with the dialog hook on recorded sources {hooked!r}, expected {_BOTH!r}")
    # The fulfillment call in the same turn proves the wiring; the dialog call must be missing.
    plain = _sources(ctx, lr, target, _PLAIN[1][0])
    assert plain == "FulfillmentCodeHook", (
        f"the intent with the dialog hook off recorded sources {plain!r}, expected only "
        f"'FulfillmentCodeHook'")

    lm.update_intent(**where, intentId=plain_id, **_intent_spec(_PLAIN, True))
    _build(ctx, lm, where)
    enabled = _sources(ctx, lr, target, _PLAIN[1][0])
    assert enabled == _BOTH, (
        f"after enabling its dialog hook the intent recorded sources {enabled!r}, "
        f"expected {_BOTH!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
