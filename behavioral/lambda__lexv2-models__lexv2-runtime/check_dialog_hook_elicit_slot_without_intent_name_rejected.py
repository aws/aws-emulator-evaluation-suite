"""dialog-hook-elicit-slot-without-intent-name-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-elicit-slot-without-intent-name-rejected"
GROUP = "dialog-code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderTea"

# Dialog hook: answers ElicitSlot for Cups; when the session attribute "reply" is "bare" it
# leaves the intent out of its session state, which the ElicitSlot format requires.
_HOOK_SOURCE = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = state.get("sessionAttributes") or {}
    reply = {"dialogAction": {"type": "ElicitSlot", "slotToElicit": "Cups"},
             "sessionAttributes": attrs}
    if attrs.get("reply") != "bare":
        reply["intent"] = {"name": state["intent"]["name"],
                           "slots": state["intent"].get("slots") or {}, "state": "InProgress"}
    return {"sessionState": reply,
            "messages": [{"contentType": "PlainText", "content": "How many cups?"}]}
'''


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *gone_codes):
    """Run undo(); a code in gone_codes means already deleted, anything else raises."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _poll(read, done, what, budget_s):
    """Read until done(value) holds; a Failed status or the deadline raises."""
    stop = time.monotonic() + budget_s
    value = None
    while time.monotonic() < stop:
        value = read()
        if done(value):
            return value
        if value == "Failed":
            raise AssertionError(f"{what} went to Failed")
        time.sleep(2)
    raise AssertionError(f"{what} was still {value!r} after {budget_s:.0f}s")


def _assumable_retry(call, what):
    """Retry call() while a role created moments ago is not yet usable by the service."""
    pause, last = 1.0, None
    for _ in range(9):
        try:
            return call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                     "ValidationException"):
                raise
            last = err.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the role stayed unusable; last refusal {last!r}")


def _service_role(ctx, principal, stem):
    """A permissionless role trusting principal, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _function(ctx):
    """The hook function; its role grants nothing, so it never writes a log group."""
    lam = ctx.client("lambda")
    role = _service_role(ctx, "lambda.amazonaws.com", "teahook")
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HOOK_SOURCE)
    name = ctx.unique_name("sim2real-xsvc-teahook-")
    arn = _assumable_retry(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role,
        Code={"ZipFile": blob.getvalue()}, Timeout=15, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_bot(lm, bot_id):
    """Delete the bot and wait for it to be gone, so its role is removed after it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 60
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot was still described 60s after DeleteBot")


def _slot(lm, where, intent_id, name, type_id, prompt):
    """A required slot with one prompt; returns its id."""
    spec = {"slotConstraint": "Required", "promptSpecification": {
        "maxRetries": 1,
        "messageGroups": [{"message": {"plainTextMessage": {"value": prompt}}}]}}
    return lm.create_slot(slotName=name, slotTypeId=type_id, intentId=intent_id,
                          valueElicitationSetting=spec, **where)["slotId"]


def _hooked_bot(ctx, fn_name, fn_arn):
    """A built tea bot whose draft alias runs fn_arn as its dialog code hook."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "teabot")
    bot_name = ctx.unique_name("sim2real-xsvc-teabot-")
    bot_id = _assumable_retry(lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _poll(lambda: lm.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          "bot", 120)
    where = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(nluIntentConfidenceThreshold=0.40, **where)
    _poll(lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "NotBuilt", "locale", 120)
    size_type = lm.create_slot_type(
        slotTypeName="TeaSize", valueSelectionSetting={"resolutionStrategy": "TopResolution"},
        slotTypeValues=[{"sampleValue": {"value": "large"}, "synonyms": [{"value": "big"}]},
                        {"sampleValue": {"value": "small"}, "synonyms": [{"value": "tiny"}]}],
        **where)["slotTypeId"]
    utterances = [{"utterance": u} for u in
                  ("order some tea", "i would like tea", "get me tea", "order a {Size} tea")]
    intent_id = lm.create_intent(intentName=_INTENT, sampleUtterances=utterances,
                                 dialogCodeHook={"enabled": True}, **where)["intentId"]
    size_id = _slot(lm, where, intent_id, "Size", size_type, "Which size of tea?")
    cups_id = _slot(lm, where, intent_id, "Cups", "AMAZON.Number", "How many cups?")
    lm.update_intent(intentId=intent_id, intentName=_INTENT, sampleUtterances=utterances,
                     dialogCodeHook={"enabled": True},
                     slotPriorities=[{"priority": 1, "slotId": size_id},
                                     {"priority": 2, "slotId": cups_id}], **where)
    lm.build_bot_locale(**where)
    _poll(lambda: lm.describe_bot_locale(**where)["botLocaleStatus"],
          lambda s: s == "Built", "locale build", max(60, min(420, _time_left(ctx) - 120)))
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"the new bot lists {len(drafts)} DRAFT aliases, expected 1"
    alias_id, alias_name = drafts[0]["botAliasId"], drafts[0]["botAliasName"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias_name, botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _poll(lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
          lambda s: s == "Available", "alias", 120)
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _refusal(call):
    """The (code, message) call() is refused with; an unexpected success raises."""
    try:
        call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError("RecognizeText succeeded on a hook reply that names no intent")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Lex refuses a turn whose dialog hook answers ElicitSlot without the current intent's name.

    The refused turn stores no dialog state; the same turn with the intent named is elicited.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lr = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _function(ctx)
    target = _hooked_bot(ctx, fn_name, fn_arn)

    control = ctx.unique_name("sim2real-tea-")
    good = lr.recognize_text(sessionId=control, text="order some tea", **target,
                             sessionState={"sessionAttributes": {"reply": "full"}})
    assert good["sessionState"]["dialogAction"] == {"type": "ElicitSlot", "slotToElicit": "Cups"}, (
        f"the control turn's dialog action is {good['sessionState'].get('dialogAction')!r}, "
        f"expected the hook's ElicitSlot of Cups"
    )

    session = ctx.unique_name("sim2real-tea-")
    got = _refusal(lambda: lr.recognize_text(
        sessionId=session, text="order some tea", **target,
        sessionState={"sessionAttributes": {"reply": "bare"}}))
    expected = ("DependencyFailedException",
                "Invalid Lambda Response: Received invalid response from Lambda: Cannot construct "
                "instance of `IntentResponse`, problem: Intent must not be null when "
                "DialogActionType is ElicitSlot at [Source: UNKNOWN; byte offset: #UNKNOWN]")
    assert got == expected, (
        f"the intent-less ElicitSlot reply was refused with {got!r}, expected {expected!r}"
    )
    after = lr.get_session(sessionId=session, **target)["sessionState"]
    assert "dialogAction" not in after and "intent" not in after, (
        f"after the refused turn GetSession reads dialog action {after.get('dialogAction')!r} "
        f"and intent {after.get('intent')!r}, expected neither stored"
    )

    # The same session and utterance, with the hook now naming the intent.
    fixed = lr.recognize_text(sessionId=session, text="order some tea", **target,
                              sessionState={"sessionAttributes": {"reply": "full"}})
    state = fixed["sessionState"]
    assert (state["dialogAction"], state["intent"]["name"]) == (
        {"type": "ElicitSlot", "slotToElicit": "Cups"}, _INTENT), (
        f"with the intent named the turn answered {state.get('dialogAction')!r} for intent "
        f"{state.get('intent', {}).get('name')!r}, expected ElicitSlot of Cups for {_INTENT!r}"
    )
    stored = lr.get_session(sessionId=session, **target)["sessionState"]
    assert stored.get("dialogAction") == {"type": "ElicitSlot", "slotToElicit": "Cups"}, (
        f"GetSession now reads dialog action {stored.get('dialogAction')!r}, expected the "
        f"ElicitSlot of Cups the accepted turn stored"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
