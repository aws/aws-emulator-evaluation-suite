"""dialog-hook-reply-eliciting-an-undefined-slot-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-reply-eliciting-an-undefined-slot-is-rejected"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BookLocker"
_SIZE_PROMPT = "Which locker size would you like?"
_UNDEFINED_SLOT = "lockerColour"
_REFUSAL = "The slot to elicit is invalid."

# The dialog hook asks Lex to elicit whichever slot the session's askFor attribute names.
_HOOK = '''
def handler(event, context):
    state = event["sessionState"]
    intent = state["intent"]
    attrs = state.get("sessionAttributes") or {}
    return {
        "sessionState": {
            "dialogAction": {"type": "ElicitSlot", "slotToElicit": attrs.get("askFor", "")},
            "intent": {"name": intent["name"], "slots": intent.get("slots"),
                       "state": "InProgress"},
            "sessionAttributes": dict(attrs, hookRan=event.get("invocationSource", "")),
        },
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


def _refused(call):
    """(code, message) of the refusal call() meets; a call that succeeds raises."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the turn was expected to be refused but returned {got!r}")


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


def _assumable_by(ctx, principal, stem):
    """A permissionless role only the named service may assume; deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _dialog_function(ctx):
    """The dialog hook; it has no log permissions, so no log group is written."""
    lam = ctx.client("lambda")
    role = _assumable_by(ctx, "lambda.amazonaws.com", "lkfn")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("locker.py", _HOOK)
    name = ctx.unique_name("sim2real-xsvc-lkhook-")
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="locker.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(lm, bot_id):
    """Delete the bot, then wait for not-found so its role is removed only afterwards."""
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


def _locker_bot(ctx, fn_name, fn_arn):
    """A built bot whose one intent has a required size slot and runs the dialog hook."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    role = _assumable_by(ctx, "lexv2.amazonaws.com", "lkbot")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-lk-"), roleArn=role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _until(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"],
           lambda s: s == "Available", "bot status")
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**where, nluIntentConfidenceThreshold=0.40)
    _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
           lambda s: s == "NotBuilt", "locale status")
    size_type = lm.create_slot_type(
        slotTypeName="LockerSize", **where,
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("small", "medium", "large")],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    phrases = [{"utterance": u} for u in ("book a locker", "I need a locker", "reserve a locker")]
    intent_id = lm.create_intent(intentName=_INTENT, **where,
                                 sampleUtterances=phrases)["intentId"]
    size = lm.create_slot(
        slotName="size", slotTypeId=size_type, intentId=intent_id, **where,
        valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
            "messageGroups": [{"message": {"plainTextMessage": {"value": _SIZE_PROMPT}}}],
            "maxRetries": 1, "allowInterrupt": True}})["slotId"]
    lm.update_intent(intentId=intent_id, intentName=_INTENT, **where, sampleUtterances=phrases,
                     slotPriorities=[{"priority": 1, "slotId": size}],
                     dialogCodeHook={"enabled": True})
    lm.build_bot_locale(**where)
    built = _until(ctx, lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
                   lambda s: s in ("Built", "Failed"), "locale build", cap_s=420.0)
    assert built == "Built", f"the locale build ended {built!r}, expected 'Built'"
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"expected one alias on the DRAFT version, found {len(drafts)}"
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=drafts[0]["botAliasId"])
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-dialog-invoke", Action="lambda:InvokeFunction",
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dialog hook reply that elicits a slot the intent does not define fails the turn with
    ValidationException and records no intent; eliciting the defined slot is followed.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _dialog_function(ctx)
    target = _locker_bot(ctx, fn_name, fn_arn)
    session = ctx.unique_name("sim2real-lks-")

    broken = {"askFor": _UNDEFINED_SLOT}
    got = _refused(lambda: lr.recognize_text(**target, sessionId=session, text="book a locker",
                                             sessionState={"sessionAttributes": broken}))
    assert got == ("ValidationException", _REFUSAL), (
        f"eliciting an undefined slot gave {got!r}, expected ValidationException "
        f"{_REFUSAL!r}")
    after = lr.get_session(**target, sessionId=session)["sessionState"]
    assert "intent" not in after, (
        f"the refused turn left intent {after.get('intent')!r} in the session")
    assert after.get("sessionAttributes") == broken, (
        f"the refused turn left attributes {after.get('sessionAttributes')!r}, expected the "
        f"request's own {broken!r}")

    # The same turn on the same session, with the hook eliciting the slot the intent defines.
    fixed = {"askFor": "size"}
    ok = lr.recognize_text(**target, sessionId=session, text="book a locker",
                           sessionState={"sessionAttributes": fixed})
    action = ok["sessionState"]["dialogAction"]
    assert (action["type"], action.get("slotToElicit")) == ("ElicitSlot", "size"), (
        f"the control turn ended with dialog action {action!r}, expected ElicitSlot size")
    assert [m["content"] for m in ok.get("messages", [])] == [_SIZE_PROMPT], (
        f"the control turn returned {ok.get('messages')!r}, expected the size prompt only")
    stored = lr.get_session(**target, sessionId=session)["sessionState"]
    assert stored["intent"]["name"] == _INTENT, (
        f"GetSession after the control turn shows intent {stored.get('intent')!r}")
    assert stored["sessionAttributes"] == dict(fixed, hookRan="DialogCodeHook"), (
        f"GetSession shows attributes {stored['sessionAttributes']!r}, expected the hook's "
        f"{dict(fixed, hookRan='DialogCodeHook')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
