"""dialog-code-hook-event-carries-transcriptions-with-resolved-slots."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-code-hook-event-carries-transcriptions-with-resolved-slots"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "BookLesson"
_SLOT = "instrument"
_VALUES = ["cello", "banjo", "flute"]
_PHRASES = ["book a {instrument} lesson", "i want a {instrument} lesson", "book a lesson"]
_TEXT = "book a banjo lesson"
_BUILD_WAIT_S = 300
_READY_WAIT_S = 120

# Each invocation writes what it was handed into a session attribute named after its source,
# so the caller reads back exactly what each code hook received.
_FUNCTION_CODE = '''
import json

def handler(event, context):
    state = event["sessionState"]
    attrs = dict(state.get("sessionAttributes") or {})
    attrs[str(event.get("invocationSource"))] = json.dumps({
        "inputTranscript": event.get("inputTranscript"),
        "transcriptions": event.get("transcriptions"),
    })
    if event.get("invocationSource") == "DialogCodeHook":
        action = {"type": "Delegate"}
        intent = state["intent"]
    else:
        action = {"type": "Close"}
        intent = {"name": state["intent"]["name"], "state": "Fulfilled"}
    return {"sessionState": {"dialogAction": action, "intent": intent, "sessionAttributes": attrs}}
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


def _lesson_intent(models, draft):
    """The intent with one optional custom slot and both code hooks switched on."""
    hooks = {"intentName": _INTENT,
             "sampleUtterances": [{"utterance": p} for p in _PHRASES],
             "dialogCodeHook": {"enabled": True},
             "fulfillmentCodeHook": {"enabled": True, "active": True}}
    type_id = models.create_slot_type(
        **draft, slotTypeName="Instrument",
        slotTypeValues=[{"sampleValue": {"value": v}} for v in _VALUES],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    intent_id = models.create_intent(**draft, **hooks)["intentId"]
    prompt = {"messageGroups": [{"message": {"plainTextMessage": {
        "value": "Which instrument would you like to learn?"}}}], "maxRetries": 1}
    slot_id = models.create_slot(
        **draft, intentId=intent_id, slotName=_SLOT, slotTypeId=type_id,
        valueElicitationSetting={"slotConstraint": "Optional",
                                 "promptSpecification": prompt})["slotId"]
    models.update_intent(**draft, intentId=intent_id, **hooks,
                         slotPriorities=[{"priority": 1, "slotId": slot_id}])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A DialogCodeHook invocation receives the turn's transcriptions, each with a confidence score
    and the slots it resolves; the fulfillment invocation is flagged FulfillmentCodeHook.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lam = ctx.client("lambda")
    models = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")

    fn_role = _service_role(ctx, "lambda.amazonaws.com", "lessonfn")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "lessonbot")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("lesson.py", _FUNCTION_CODE)
    fn_name = ctx.unique_name("sim2real-xsvc-lessonfn-")
    fn_arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=fn_name, Runtime="python3.13", Handler="lesson.handler", Role=fn_role,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], "CreateFunction")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    bot_name = ctx.unique_name("sim2real-xsvc-lessonbot-")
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
    _lesson_intent(models, draft)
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

    session = ctx.unique_name("sim2real-sess-")
    turn = runtime.recognize_text(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                                  sessionId=session, text=_TEXT)
    attrs = turn["sessionState"]["sessionAttributes"]
    assert set(attrs) == {"DialogCodeHook", "FulfillmentCodeHook"}, (
        f"the turn's session attributes are keyed {sorted(attrs)!r}; expected one entry written "
        f"by a DialogCodeHook invocation and one by a FulfillmentCodeHook invocation"
    )
    dialog = json.loads(attrs["DialogCodeHook"])
    assert dialog["inputTranscript"] == _TEXT, (
        f"the dialog hook was handed inputTranscript {dialog['inputTranscript']!r}, sent {_TEXT!r}"
    )
    heard = dialog["transcriptions"]
    assert isinstance(heard, list) and heard, (
        f"the dialog hook was handed transcriptions {heard!r}, expected a non-empty list"
    )
    for entry in heard:
        score = entry.get("transcriptionConfidence")
        assert isinstance(score, (int, float)) and 0 <= score <= 1, (
            f"a transcription entry carries transcriptionConfidence {score!r}, expected a score "
            f"between 0 and 1: {entry!r}"
        )
        assert isinstance(entry.get("resolvedSlots"), dict), (
            f"a transcription entry carries resolvedSlots {entry.get('resolvedSlots')!r}, "
            f"expected a map of slot names: {entry!r}"
        )
    matching = [e for e in heard if e.get("transcription") == _TEXT]
    assert len(matching) == 1, (
        f"{len(matching)} transcription entries read {_TEXT!r}; entries: {heard!r}"
    )
    resolved = matching[0]["resolvedSlots"].get(_SLOT, {}).get("value", {})
    assert (resolved.get("originalValue"), resolved.get("resolvedValues")) == ("banjo", ["banjo"]), (
        f"the transcription resolved {_SLOT!r} to {resolved!r}, expected banjo"
    )
    assert matching[0].get("resolvedContext") == {"intent": _INTENT}, (
        f"the transcription's resolvedContext is {matching[0].get('resolvedContext')!r}, "
        f"expected intent {_INTENT!r}"
    )

    filled = turn["sessionState"]["intent"]
    assert (filled["name"], filled["state"]) == (_INTENT, "Fulfilled"), (
        f"the turn ended {filled!r}, expected {_INTENT} Fulfilled after both hooks ran"
    )
    assert filled["slots"][_SLOT]["value"]["interpretedValue"] == "banjo", (
        f"the delegated turn filled {_SLOT!r} as {filled['slots'][_SLOT]!r}, expected banjo"
    )
    stored = runtime.get_session(botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
                                 sessionId=session)["sessionState"]
    assert stored["sessionAttributes"] == attrs, (
        f"GetSession holds attributes keyed {sorted(stored['sessionAttributes'])!r}, expected "
        f"what the fulfillment hook returned, keyed {sorted(attrs)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
