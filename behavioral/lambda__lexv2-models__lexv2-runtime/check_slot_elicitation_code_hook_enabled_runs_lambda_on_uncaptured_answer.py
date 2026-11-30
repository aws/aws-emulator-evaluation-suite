"""slot-elicitation-code-hook-enabled-runs-lambda-on-uncaptured-answer."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "slot-elicitation-code-hook-enabled-runs-lambda-on-uncaptured-answer"
GROUP = "code-hook-invocation"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_TEST_ALIAS = "TSTALIASID"
_STILL_BUILDING = {"Creating", "Building", "Processing", "ReadyExpressTesting", "NotBuilt"}

# Each run of the handler appends its label, what it heard and the slot it saw to a session
# attribute, then hands the turn back to Lex to continue.
_HANDLER = '''
import json

def handler(event, context):
    state = event.get("sessionState") or {}
    attrs = dict(state.get("sessionAttributes") or {})
    intent = dict(state.get("intent") or {})
    slot = (intent.get("slots") or {}).get("Hue") or {}
    log = json.loads(attrs.get("hook_log", "[]"))
    log.append({
        "label": event.get("invocationLabel"),
        "source": event.get("invocationSource"),
        "heard": event.get("inputTranscript"),
        "hue": (slot.get("value") or {}).get("resolvedValues") or [],
    })
    attrs["hook_log"] = json.dumps(log)
    return {
        "sessionState": {
            "sessionAttributes": attrs,
            "dialogAction": {"type": "Delegate"},
            "intent": intent,
        }
    }
'''


def _budget(ctx, cap: float, floor: float = 20.0) -> float:
    left = ctx.time_left()
    if left is None:
        return cap
    return max(floor, min(cap, left - 30.0))


def _until(ctx, read, ready, cap: float, what: str):
    """Read until ``ready(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + _budget(ctx, cap)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read was {value!r}")
        time.sleep(2)


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _clear_log_group(ctx, logs, name: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + _budget(ctx, 60.0, floor=10.0)
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"log group {name} kept reappearing after deletes")
        time.sleep(2)


def _role(ctx, iam, service: str, label: str, inline: dict | None) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="speech", PolicyDocument=json.dumps(inline))
        ctx.on_cleanup(_gone(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="speech"), "NoSuchEntity"))
    return arn


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _clear_log_group(ctx, logs, f"/aws/lambda/{n}"))
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="index.handler", Code={"ZipFile": _zip()}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_gone(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    _until(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
           lambda s: s != "Pending", 120.0, "the function to leave Pending")
    return arn


def _drop_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot and wait until it no longer describes, so its role outlives it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _budget(ctx, 120.0, floor=15.0)
    while True:
        try:
            lex.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("bot still describes after its delete")
        time.sleep(2)


def _bot(ctx, lex, role_arn: str) -> str:
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lex, b))
    status = _until(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
                    lambda s: s not in ("Creating",), 180.0, "the bot to become available")
    assert status == "Available", f"bot settled at {status!r}, expected 'Available'"
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                          nluIntentConfidenceThreshold=0.4)
    _until(ctx, lambda: lex.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        lambda s: s != "Creating", 180.0, "the locale to be created")
    return bot_id


def _resolved(intent: dict) -> list:
    slot = (intent.get("slots") or {}).get("Hue") or {}
    return list((slot.get("value") or {}).get("resolvedValues") or [])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With a slot's elicitationCodeHook enabled, an answer the slot cannot capture runs the
    alias's Lambda with that hook's label before Lex re-elicits the same slot.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-attach-api.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    lex, rt = ctx.client("lexv2-models"), ctx.client("lexv2-runtime")

    speech = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}]}
    lex_role = _role(ctx, iam, "lexv2.amazonaws.com", "lexbot", speech)
    fn_role = _role(ctx, iam, "lambda.amazonaws.com", "lexfn", None)
    fn_arn = _function(ctx, lam, logs, fn_role)
    bot_id = _bot(ctx, lex, lex_role)

    kw = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    type_id = lex.create_slot_type(
        slotTypeName="PaintHue",
        slotTypeValues=[{"sampleValue": {"value": "teal"}}, {"sampleValue": {"value": "amber"}}],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"}, **kw,
    )["slotTypeId"]
    utterances = [{"utterance": "paint the fence"}, {"utterance": "I want the fence painted"}]
    intent_id = lex.create_intent(
        intentName="PaintFence", sampleUtterances=utterances,
        dialogCodeHook={"enabled": True}, **kw,
    )["intentId"]
    slot_id = lex.create_slot(
        intentId=intent_id, slotName="Hue", slotTypeId=type_id, **kw,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "messageGroups": [{"message": {"plainTextMessage": {"value": "Which hue?"}}}],
                "maxRetries": 2,
            },
            "slotCaptureSetting": {"elicitationCodeHook": {
                "enableCodeHookInvocation": True, "invocationLabel": "hueRetry"}},
        },
    )["slotId"]
    lex.update_intent(
        intentId=intent_id, intentName="PaintFence", sampleUtterances=utterances,
        dialogCodeHook={"enabled": True}, slotPriorities=[{"priority": 1, "slotId": slot_id}],
        **kw,
    )
    lex.build_bot_locale(**kw)
    built = _until(ctx, lambda: lex.describe_bot_locale(**kw)["botLocaleStatus"],
                   lambda s: s not in _STILL_BUILDING, 600.0, "the locale build")
    assert built == "Built", f"locale build ended {built!r}, expected 'Built'"

    alias_arn = f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{_TEST_ALIAS}"
    lam.add_permission(FunctionName=fn_arn, StatementId="lex-test-alias",
                       Action="lambda:InvokeFunction", Principal="lexv2.amazonaws.com",
                       SourceArn=alias_arn)
    lex.update_bot_alias(
        botId=bot_id, botAliasId=_TEST_ALIAS, botAliasName="TestBotAlias", botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _until(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=_TEST_ALIAS)
           ["botAliasStatus"], lambda s: s == "Available", 120.0, "the test alias update")

    session = ctx.unique_name("s")

    def say(text: str) -> tuple[dict, list]:
        state = rt.recognize_text(botId=bot_id, botAliasId=_TEST_ALIAS, localeId=_LOCALE,
                                  sessionId=session, text=text)["sessionState"]
        log = json.loads((state.get("sessionAttributes") or {}).get("hook_log", "[]"))
        return state, log

    opened, before = say("paint the fence")
    assert opened["dialogAction"].get("slotToElicit") == "Hue", (
        f"opening turn elicited {opened['dialogAction']!r}, expected the Hue slot")
    assert all(e["label"] != "hueRetry" for e in before), (
        f"the retry hook ran before any failed answer: {before!r}")

    # 'gravel' is no value of the slot type, so the capture fails and the slot is re-elicited.
    missed, after = say("gravel")
    retries = [e for e in after[len(before):] if e["label"] == "hueRetry"]
    assert len(retries) == 1, (
        f"after an uncapturable answer the hook log gained {after[len(before):]!r}, expected one "
        "hueRetry invocation")
    hit = retries[0]
    assert hit["source"] == "DialogCodeHook" and hit["heard"] == "gravel", (
        f"the retry invocation carried {hit!r}, expected DialogCodeHook hearing 'gravel'")
    assert hit["hue"] == [], f"the retry invocation saw Hue resolved to {hit['hue']!r}"
    assert missed["dialogAction"]["type"] == "ElicitSlot" and \
        missed["dialogAction"].get("slotToElicit") == "Hue", (
            f"after the retry hook Lex answered {missed['dialogAction']!r}, expected ElicitSlot Hue")

    # The same slot still captures a declared value once it is offered.
    filled, _ = say("teal")
    assert _resolved(filled["intent"]) == ["teal"], (
        f"Hue resolved to {_resolved(filled['intent'])!r} after 'teal', expected ['teal']")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
