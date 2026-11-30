"""elicit-slot-hook-reply-without-slot-to-elicit-is-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elicit-slot-hook-reply-without-slot-to-elicit-is-rejected"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "ReserveCourt"
_SLOT = "sport"
_PHRASES = ["reserve a court", "book a {sport} court", "i need a {sport} court"]
_TEXT = "reserve a court"
_UNNAMED_SLOT = (
    "Invalid Lambda Response: Received invalid response from Lambda: Cannot construct instance "
    "of `IntentResponse`, problem: SlotToElicit must not be null when DialogActionType is "
    "ElicitSlot at [Source: UNKNOWN; byte offset: #UNKNOWN]"
)
_BUILD_WAIT_S = 300
_READY_WAIT_S = 120

# The dialog hook always answers ElicitSlot with its own prompt; the caller's "form" request
# attribute decides whether the reply names the slot to elicit, as the response format requires.
_FUNCTION_CODE = '''
def handler(event, context):
    asked = event.get("requestAttributes") or {}
    action = {"type": "ElicitSlot"}
    if asked.get("form") != "unnamed":
        action["slotToElicit"] = "sport"
    return {
        "sessionState": {
            "dialogAction": action,
            "intent": {"name": event["sessionState"]["intent"]["name"]},
            "sessionAttributes": event["sessionState"].get("sessionAttributes") or {},
        },
        "messages": [{"contentType": "PlainText",
                      "content": "court " + asked.get("ticket", "")[::-1] + ": which sport?"}],
    }
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _allowance(ctx, cap_s):
    """Seconds a wait may take: its cap, cut to what the runner leaves, never under 15 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 45.0))


def _settle(ctx, read, goal, what, cap_s):
    """Read until read() returns goal; a Failed status or the allowance running out raises."""
    stop = time.monotonic() + _allowance(ctx, cap_s)
    while True:
        value = read()
        if value == goal:
            return
        assert value != "Failed", f"{what} went to Failed while waiting for {goal!r}"
        if time.monotonic() >= stop:
            raise AssertionError(f"{what} was {value!r}, never {goal!r}")
        time.sleep(2)


def _while_role_settles(ctx, call, what):
    """Run call(), retrying with backoff while IAM has not yet propagated a new role."""
    pause = 1.0
    stop = time.monotonic() + _allowance(ctx, 60.0)
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidParameterValueException", "ValidationException"):
                raise
            detail = f"{code}: {exc.response['Error']['Message']}"
        if time.monotonic() >= stop:
            break
        time.sleep(pause)
        pause = min(2 * pause, 8.0)
    raise AssertionError(f"{what} kept failing on the fresh role: {detail}")


def _service_role(ctx, principal, stem):
    """An empty role only the given service may assume, deleted at cleanup."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_bot(ctx, models, bot_id):
    """Delete the bot (its locale, intents and test alias with it) and wait until it is gone."""
    try:
        models.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + 90
    while time.monotonic() < stop:
        try:
            models.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the bot still described 90 s after DeleteBot")


def _refused(call):
    """The (code, message) call() is refused with; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the turn was expected to be refused but succeeded: {answer!r}")


def _court_intent(models, draft):
    """The intent with one optional custom slot and its dialog hook on."""
    spec = {"intentName": _INTENT,
            "sampleUtterances": [{"utterance": p} for p in _PHRASES],
            "dialogCodeHook": {"enabled": True}}
    type_id = models.create_slot_type(
        **draft, slotTypeName="Sport",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in ("tennis", "squash")],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    intent_id = models.create_intent(**draft, **spec)["intentId"]
    prompt = {"messageGroups": [{"message": {"plainTextMessage": {
        "value": "Tennis or squash?"}}}], "maxRetries": 1}
    slot_id = models.create_slot(
        **draft, intentId=intent_id, slotName=_SLOT, slotTypeId=type_id,
        valueElicitationSetting={"slotConstraint": "Optional",
                                 "promptSpecification": prompt})["slotId"]
    models.update_intent(**draft, intentId=intent_id, **spec,
                         slotPriorities=[{"priority": 1, "slotId": slot_id}])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A dialog hook reply of type ElicitSlot that names no slotToElicit fails the turn with
    DependencyFailedException; the same reply naming the slot elicits it with the hook's prompt.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-response-format.html
    """
    lam = ctx.client("lambda")
    models = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")

    fn_role = _service_role(ctx, "lambda.amazonaws.com", "courtfn")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "courtbot")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("court.py", _FUNCTION_CODE)
    fn_name = ctx.unique_name("sim2real-xsvc-courtfn-")
    fn_arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="court.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot_name = ctx.unique_name("sim2real-xsvc-courtbot-")
    bot_id = _while_role_settles(ctx, lambda: models.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, models, b))
    _settle(ctx, lambda: models.describe_bot(botId=bot_id)["botStatus"], "Available", "the bot",
            _READY_WAIT_S)
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    models.create_bot_locale(**draft, nluIntentConfidenceThreshold=0.40)
    _settle(ctx, lambda: models.describe_bot_locale(**draft)["botLocaleStatus"], "NotBuilt",
            "the new locale", _READY_WAIT_S)
    _court_intent(models, draft)
    models.build_bot_locale(**draft)
    _settle(ctx, lambda: models.describe_bot_locale(**draft)["botLocaleStatus"], "Built",
            "the locale build", _BUILD_WAIT_S)

    test_aliases, token = [], {}
    while True:
        page = models.list_bot_aliases(botId=bot_id, **token)
        test_aliases += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        if not page.get("nextToken"):
            break
        token = {"nextToken": page["nextToken"]}
    assert len(test_aliases) == 1, f"the bot has {len(test_aliases)} DRAFT aliases, expected 1"
    alias_id = test_aliases[0]["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    models.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=test_aliases[0]["botAliasName"],
        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {"enabled": True,
            "codeHookSpecification": {"lambdaCodeHook": {
                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: models.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
            ["botAliasStatus"], "Available", "the test alias", _READY_WAIT_S)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}

    session = ctx.unique_name("sim2real-sess-")
    member = {"member": ctx.unique_name("m")}
    got = _refused(lambda: runtime.recognize_text(
        **target, sessionId=session, text=_TEXT, sessionState={"sessionAttributes": member},
        requestAttributes={"form": "unnamed", "ticket": ctx.unique_name("t")}))
    assert got == ("DependencyFailedException", _UNNAMED_SLOT), (
        f"an ElicitSlot reply naming no slot gave {got!r}, expected DependencyFailedException "
        f"{_UNNAMED_SLOT!r}"
    )
    after = runtime.get_session(**target, sessionId=session)["sessionState"]
    assert "intent" not in after and "dialogAction" not in after, (
        f"the refused turn left intent {after.get('intent')!r} and dialog action "
        f"{after.get('dialogAction')!r} in the session; it must record neither"
    )
    assert after.get("sessionAttributes") == member, (
        f"after the refused turn the session holds {after.get('sessionAttributes')!r}, expected "
        f"only the caller's own {member!r}"
    )

    # Positive control: the identical turn on the same session, the reply naming the slot.
    ticket = ctx.unique_name("t")
    ok = runtime.recognize_text(**target, sessionId=session, text=_TEXT,
                                sessionState={"sessionAttributes": member},
                                requestAttributes={"form": "named", "ticket": ticket})
    asked = ok["sessionState"]["dialogAction"]
    assert (asked["type"], asked.get("slotToElicit")) == ("ElicitSlot", _SLOT), (
        f"the reply naming the slot led to dialog action {asked!r}, expected ElicitSlot {_SLOT!r}"
    )
    said = [m["content"] for m in ok.get("messages", [])]
    assert said == [f"court {ticket[::-1]}: which sport?"], (
        f"the elicitation said {said!r}, expected only the hook's own prompt"
    )
    stored = runtime.get_session(**target, sessionId=session)["sessionState"]
    assert (stored["intent"]["name"], stored["dialogAction"].get("slotToElicit")) == (
        _INTENT, _SLOT), (
        f"GetSession after the control turn shows intent {stored.get('intent')!r} and dialog "
        f"action {stored.get('dialogAction')!r}, expected {_INTENT!r} eliciting {_SLOT!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
