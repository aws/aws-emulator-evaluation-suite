"""code-hook-elicit-slot-reply-without-slot-to-elicit-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-elicit-slot-reply-without-slot-to-elicit-rejected"
GROUP = "code-hook-reply"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BookLane"
_SIZES = ["morning", "evening", "weekend"]
_UTTERANCES = ["book a {Slot} lane", "reserve a lane for the {Slot}", "I need a {Slot} lane"]
_TEXT = "book a evening lane"

# The fulfillment function asks Lex to elicit the slot again; the caller's "reply" request
# attribute decides whether the ElicitSlot action names the slot or leaves slotToElicit out.
_HANDLER = '''
def handler(event, context):
    intent = event["sessionState"]["intent"]
    action = {"type": "ElicitSlot"}
    if (event.get("requestAttributes") or {}).get("reply") == "named":
        action["slotToElicit"] = "Slot"
    return {
        "sessionState": {
            "dialogAction": action,
            "intent": {"name": intent["name"], "slots": intent.get("slots"),
                       "state": "InProgress"},
        },
        "messages": [{"contentType": "PlainText", "content": "Which time again?"}],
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
    role = _make_role(ctx, "lambda.amazonaws.com", "elicit-fn")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    name = ctx.unique_name("sim2real-xsvc-elicit-")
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


def _required_slot(lm, where, intent_id, name, type_id, prompt):
    """A required single-valued slot of the intent."""
    return lm.create_slot(
        slotName=name, slotTypeId=type_id, intentId=intent_id, **where,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "maxRetries": 1,
                "messageGroups": [{"message": {"plainTextMessage": {"value": prompt}}}]}})["slotId"]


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


def _refusal(call):
    """The (code, message, status) a refused call raised; a call that succeeds raises."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A code hook's ElicitSlot reply that omits slotToElicit fails the turn with a 424
    DependencyFailedException and stores no session; the same reply naming the slot succeeds.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")
    lam = ctx.client("lambda")

    bot_role = _make_role(ctx, "lexv2.amazonaws.com", "elicit-bot")
    fn_name, fn_arn = _make_function(ctx)

    bot_name = ctx.unique_name("sim2real-xsvc-elicit-bot-")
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
    slot_type = _slot_type(lm, where, "LaneTime", _SIZES)
    utterances = [{"utterance": u} for u in _UTTERANCES]
    intent_id = lm.create_intent(intentName=_INTENT, **where, sampleUtterances=utterances,
                                 fulfillmentCodeHook={"enabled": True})["intentId"]
    slot_id = _required_slot(lm, where, intent_id, "Slot", slot_type, "Which time?")
    lm.update_intent(intentId=intent_id, intentName=_INTENT, **where,
                     sampleUtterances=utterances, fulfillmentCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": slot_id}])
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

    control = ctx.unique_name("lane-ok-")
    named = lr.recognize_text(**target, sessionId=control, text=_TEXT,
                              requestAttributes={"reply": "named"})
    action = named["sessionState"]["dialogAction"]
    assert (action.get("type"), action.get("slotToElicit")) == ("ElicitSlot", "Slot"), (
        f"a reply naming the slot answered dialog action {action!r}, expected ElicitSlot 'Slot'")

    broken = ctx.unique_name("lane-bad-")
    got = _refusal(lambda: lr.recognize_text(**target, sessionId=broken, text=_TEXT,
                                             requestAttributes={"reply": "unnamed"}))
    expected = (
        "DependencyFailedException",
        "Invalid Lambda Response: Received invalid response from Lambda: Cannot construct "
        "instance of `IntentResponse`, problem: SlotToElicit must not be null when "
        "DialogActionType is ElicitSlot at [Source: UNKNOWN; byte offset: #UNKNOWN]",
        424,
    )
    assert got == expected, f"an ElicitSlot reply without slotToElicit gave {got!r}"

    missing = _refusal(lambda: lr.get_session(**target, sessionId=broken))
    assert missing == (
        "ResourceNotFoundException",
        f"The session for user {broken} doesn\u2019t exist or has expired.",
        404,
    ), f"the refused turn's session read back as {missing!r}, expected no stored session"

    retried = lr.recognize_text(**target, sessionId=broken, text=_TEXT,
                                requestAttributes={"reply": "named"})
    action = retried["sessionState"]["dialogAction"]
    assert (action.get("type"), action.get("slotToElicit")) == ("ElicitSlot", "Slot"), (
        f"the same turn with the slot named answered {action!r}, expected ElicitSlot 'Slot'")
    stored = lr.get_session(**target, sessionId=broken)["sessionState"]
    assert (stored["intent"]["name"], stored["dialogAction"].get("slotToElicit")) == (
        _INTENT, "Slot"), (
        f"GetSession after the accepted turn reads {stored!r}, expected {_INTENT!r} eliciting "
        f"'Slot'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
