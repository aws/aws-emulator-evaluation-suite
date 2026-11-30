"""dialog-hook-speech-event-transcriptions-carry-resolved-slot-original-value."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dialog-hook-speech-event-transcriptions-carry-resolved-slot-original-value"
GROUP = "code-hooks"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "OrderSmoothie"
_SLOT = "Fruit"
_FRUITS = ("mango", "banana", "strawberry")
_SPOKEN_FRUIT = "banana"
_SPOKEN = f"I would like a {_SPOKEN_FRUIT} smoothie"
_SAMPLES = ("i would like a {Fruit} smoothie", "order a smoothie", "a {Fruit} smoothie please")
# Transcription alternatives are offered for 8 kHz audio.
_AUDIO_TYPE = ("audio/lpcm; sample-rate=8000; sample-size-bits=16; channel-count=1; "
               "is-big-endian=false")

# The dialog hook reports what its event carried, then lets Lex carry on.
_HANDLER = '''
import json


def handler(event, context):
    state = event["sessionState"]
    picks = []
    for t in event.get("transcriptions") or []:
        resolved = t.get("resolvedSlots") or {}
        slot = resolved.get("Fruit") or {}
        picks.append({"text": t.get("transcription"), "slotted": "Fruit" in resolved,
                      "original": (slot.get("value") or {}).get("originalValue")})
    attrs = dict(state.get("sessionAttributes") or {})
    attrs["hookPicks"] = json.dumps(picks)
    attrs["hookTranscript"] = str(event.get("inputTranscript", "<missing>"))
    attrs["hookMode"] = str(event.get("inputMode", "<missing>"))
    attrs["hookSource"] = str(event.get("invocationSource", "<missing>"))
    return {"sessionState": {"dialogAction": {"type": "Delegate"}, "intent": state["intent"],
                             "sessionAttributes": attrs}}
'''


def _teardown(undo, *not_found):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=60.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _window(ctx, cap_s):
    """Seconds a wait may use: at most ``cap_s``, never past the check's own budget."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _settle(ctx, read, wanted, label, cap_s=180.0):
    """Poll ``read()`` until it returns a member of ``wanted``; raise on a Failed status."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    seen = None
    while True:
        seen = read()
        if seen in wanted:
            return seen
        assert seen != "Failed", f"{label} went to Failed"
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} stayed {seen!r}; wanted one of {sorted(wanted)}")
        time.sleep(2)


def _until_role_usable(ctx, create, label):
    """Retry ``create`` while a just-made role is not assumable yet (at most 10 attempts)."""
    deadline = time.monotonic() + _window(ctx, 90.0)
    delay, last = 1.0, None
    for _ in range(10):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            last = exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{label}: the role was never accepted: {last!r}")


def _service_role(ctx, principal, label):
    """A role only ``principal`` may assume, with no permissions of its own."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _hook_function(ctx):
    """The code-hook function; it may write no logs, so it leaves no log group."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", "hookfn")
    name = ctx.unique_name("sim2real-xsvc-hook-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("hook.py", _HANDLER)
    arn = _until_role_usable(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": blob.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(lm, bot_id):
    """Delete the bot and wait for it to be gone before its role goes."""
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
    raise AssertionError(f"bot {bot_id} still listed 50s after DeleteBot")


def _unpack(header):
    """A RecognizeUtterance header: gzip, then base64, of JSON."""
    return json.loads(gzip.decompress(base64.b64decode(header)).decode("utf-8"))


def _wired_bot(ctx, fn_name, fn_arn):
    """A built bot whose slot-filling intent runs the dialog hook; returns (bot, alias)."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "lexbot")
    bot_id = _until_role_usable(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(lm, b))
    _settle(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    _settle(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"NotBuilt"}, "locale")
    kind = lm.create_slot_type(
        slotTypeName="FruitKind", botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        slotTypeValues=[{"sampleValue": {"value": f}} for f in _FRUITS],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"})["slotTypeId"]
    base = {"intentName": _INTENT, "botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE,
            "sampleUtterances": [{"utterance": u} for u in _SAMPLES],
            "dialogCodeHook": {"enabled": True}}
    intent_id = lm.create_intent(**base)["intentId"]
    slot_id = lm.create_slot(
        slotName=_SLOT, botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        intentId=intent_id, slotTypeId=kind,
        valueElicitationSetting={"slotConstraint": "Required", "promptSpecification": {
            "messageGroups": [{"message": {"plainTextMessage": {"value": "Which fruit?"}}}],
            "maxRetries": 1}})["slotId"]
    lm.update_intent(intentId=intent_id, slotPriorities=[{"priority": 1, "slotId": slot_id}],
                     **base)
    lm.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _settle(ctx, lambda: lm.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"Built"}, "locale build", cap_s=420.0)
    drafts, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [a for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"expected the one DRAFT test alias, found {len(drafts)}"
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=drafts[0]["botAliasId"])
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-test-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/"
                  f"{alias['botAliasId']}")
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"], botAliasName=alias["botAliasName"],
        botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: lm.describe_bot_alias(
        botId=bot_id, botAliasId=alias["botAliasId"])["botAliasStatus"], {"Available"}, "alias")
    return bot_id, alias["botAliasId"]


def _until_lex_can_invoke(ctx, lr, where, text, **extra):
    """Send a warm-up turn in its own session until the new invoke permission has taken effect."""
    deadline = time.monotonic() + _window(ctx, 90.0)
    delay, last = 1.0, None
    for _ in range(10):
        try:
            lr.recognize_text(**where, sessionId=ctx.unique_name("sim2real-warm-"), text=text,
                              **extra)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "DependencyFailedException" or "Access denied" not in err["Message"]:
                raise
            last = err["Message"]
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"Lex never got to invoke the function: {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A spoken turn's dialog-hook event lists transcriptions whose resolvedSlots nest the heard
    slot value under value.originalValue, with inputMode Speech and the recognized inputTranscript.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/using-transcript-confidence-scores.html
    """
    lr = ctx.client("lexv2-runtime")
    polly = ctx.client("polly")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id, alias_id = _wired_bot(ctx, fn_name, fn_arn)
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    _until_lex_can_invoke(ctx, lr, where, "a mango smoothie please")

    speech = polly.synthesize_speech(Text=_SPOKEN, OutputFormat="pcm", SampleRate="8000",
                                     VoiceId="Joanna")["AudioStream"].read()
    assert len(speech) > 8000, f"synthesized only {len(speech)} bytes of 8 kHz audio"
    session = ctx.unique_name("sim2real-sess-")
    turn = lr.recognize_utterance(**where, sessionId=session, requestContentType=_AUDIO_TYPE,
                                  responseContentType="text/plain; charset=utf-8",
                                  inputStream=speech)
    heard = _unpack(turn["inputTranscript"])
    assert isinstance(heard, str) and _SPOKEN_FRUIT in heard.lower(), (
        f"the recognized inputTranscript was {heard!r}; it should contain the spoken "
        f"{_SPOKEN_FRUIT!r}"
    )
    state = _unpack(turn["sessionState"])
    assert state["intent"]["name"] == _INTENT, (
        f"the spoken turn resolved to {state['intent']['name']!r}, expected {_INTENT!r}"
    )
    filled = ((state["intent"].get("slots") or {}).get(_SLOT) or {}).get("value") or {}
    assert str(filled.get("interpretedValue", "")).lower() == _SPOKEN_FRUIT, (
        f"the {_SLOT} slot resolved to {filled!r}, expected the spoken {_SPOKEN_FRUIT!r}"
    )

    attrs = lr.get_session(**where, sessionId=session)["sessionState"].get(
        "sessionAttributes", {})
    assert (attrs.get("hookMode"), attrs.get("hookSource")) == ("Speech", "DialogCodeHook"), (
        f"the hook saw inputMode/invocationSource {attrs.get('hookMode')!r}/"
        f"{attrs.get('hookSource')!r}, expected 'Speech'/'DialogCodeHook'"
    )
    assert attrs.get("hookTranscript") == heard, (
        f"the event's inputTranscript was {attrs.get('hookTranscript')!r}, but the turn reported "
        f"the recognized text {heard!r}"
    )
    picks = json.loads(attrs.get("hookPicks", "[]"))
    assert picks, f"the speech event carried no transcriptions; attributes were {attrs!r}"
    assert all(isinstance(p["text"], str) and p["text"] for p in picks), (
        f"every transcription entry carries its text; got {picks!r}"
    )
    assert picks[0]["slotted"], (
        f"the top transcription carries no resolvedSlots.{_SLOT}; entries were {picks!r}"
    )
    slotted = [p for p in picks if p["slotted"]]
    assert all(isinstance(p["original"], str) and p["original"].strip() for p in slotted), (
        f"every transcription with resolvedSlots.{_SLOT} nests a non-empty value.originalValue; "
        f"entries were {picks!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
