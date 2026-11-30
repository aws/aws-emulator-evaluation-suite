"""spoken-turn-hook-event-lists-one-to-three-scored-transcriptions."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spoken-turn-hook-event-lists-one-to-three-scored-transcriptions"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models"]

_LOCALE = "en_US"
# Transcription confidence scores are produced for 8 kHz audio input.
_AUDIO_TYPE = "audio/lpcm; sample-rate=8000; sample-size-bits=16; channel-count=1; is-big-endian=false"

# The function describes the event's input mode and each transcription entry back through a
# session attribute, so what Lex V2 sent is read from the turn that invoked it.
_HANDLER = '''
import json


def _kind(v):
    if isinstance(v, bool) or v is None:
        return repr(v)
    if isinstance(v, (int, float)):
        return "number"
    return type(v).__name__


def handler(event, context):
    rows = []
    for t in event.get("transcriptions") or []:
        rows.append({
            "transcription": t.get("transcription"),
            "rawTranscription": t.get("rawTranscription"),
            "confidence": t.get("transcriptionConfidence"),
            "kinds": {k: _kind(t.get(k)) for k in
                      ("transcription", "rawTranscription", "transcriptionConfidence")},
        })
    report = {
        "inputMode": event.get("inputMode"),
        "intent": event["sessionState"]["intent"].get("name"),
        "listed": isinstance(event.get("transcriptions"), list),
        "rows": rows,
    }
    intent = event["sessionState"]["intent"]
    intent["state"] = "Fulfilled"
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": intent,
            "sessionAttributes": {"heard": json.dumps(report)},
        }
    }
'''


def _undo_unless_gone(undo, *missing):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _poll(ctx, read, ready, what, cap_s=600.0):
    """Re-read until ``ready`` holds, inside the check's remaining time; raise naming the last read."""
    left = ctx.time_left()
    limit = min(cap_s, max(30.0, (left if left is not None else cap_s) - 90.0))
    stop = time.monotonic() + limit
    while True:
        seen = read()
        if ready(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _retrying(ctx, call, code):
    """``call()``, retried with backoff while a fresh role still answers ``code``."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            left = ctx.time_left()
            if (exc.response["Error"]["Code"] != code or attempt == 9
                    or (left is not None and left < 120)):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _assumable_by(ctx, iam, principal):
    """A role with no permissions that only ``principal`` can assume; deleted in cleanup."""
    name = ctx.unique_name("sim2real-xsvc-v-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _listener(ctx, lam, role_arn):
    """Deploy the describing function and wait until it is Active."""
    name = ctx.unique_name("sim2real-xsvc-heard-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("heard.py", _HANDLER)
    arn = _retrying(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="heard.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
    )["FunctionArn"], "InvalidParameterValueException")
    ctx.on_cleanup(_undo_unless_gone(lambda n=name: lam.delete_function(FunctionName=n),
                                     "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _delete_bot_and_wait(ctx, lex, bot_id):
    """Delete the bot and wait until it is gone, so its role and function outlive it."""
    try:
        lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def state():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _poll(ctx, state, lambda s: s is None, "the bot deletion", cap_s=150.0)


def _ticket_bot(ctx, lex, role_arn):
    """A bot with one slotless intent whose fulfillment invokes the alias code hook."""
    bot_id = _retrying(ctx, lambda: lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-voice-"), roleArn=role_arn,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"], "ValidationException")
    ctx.on_cleanup(lambda b=bot_id: _delete_bot_and_wait(ctx, lex, b))
    _poll(ctx, lambda: lex.describe_bot(botId=bot_id)["botStatus"],
          lambda s: s != "Creating", "the bot to leave Creating")
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lex.create_bot_locale(nluIntentConfidenceThreshold=0.4, **draft)
    _poll(ctx, lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"],
          lambda s: s != "Creating", "the locale to leave Creating")
    lex.create_intent(
        intentName="CheckBalance",
        sampleUtterances=[{"utterance": "check my account balance"},
                          {"utterance": "what is my account balance"},
                          {"utterance": "tell me my balance"}],
        fulfillmentCodeHook={"enabled": True}, **draft)
    lex.build_bot_locale(**draft)
    ended = _poll(ctx, lambda: lex.describe_bot_locale(**draft),
                  lambda d: d["botLocaleStatus"] in ("Built", "Failed", "NotBuilt"),
                  "the locale build")
    assert ended["botLocaleStatus"] == "Built", (
        f"the locale build ended {ended['botLocaleStatus']!r}: {ended.get('failureReasons')!r}")
    return bot_id


def _alias_on_draft(lex, bot_id):
    """The one alias of the bot that serves DRAFT, from every page of the alias list."""
    rows, token = [], None
    while True:
        page = lex.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        rows.extend(page["botAliasSummaries"])
        token = page.get("nextToken")
        if not token:
            break
    match = [a for a in rows if a.get("botVersion") == "DRAFT"]
    assert len(match) == 1, f"expected one alias serving DRAFT, saw {len(match)} of {len(rows)}"
    return match[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A spoken turn's code hook event lists one to three transcriptions, each with a transcription,
    a rawTranscription and a numeric transcriptionConfidence between 0 and 1.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/using-transcript-confidence-scores.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    lex = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")
    polly = ctx.client("polly")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    fn_name, fn_arn = _listener(ctx, lam, _assumable_by(ctx, iam, "lambda.amazonaws.com"))
    bot_id = _ticket_bot(ctx, lex, _assumable_by(ctx, iam, "lexv2.amazonaws.com"))
    alias = _alias_on_draft(lex, bot_id)
    alias_id = alias["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lexv2-voice", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com",
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}",
    )
    lex.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}},
    )
    _poll(ctx, lambda: lex.describe_bot_alias(botId=bot_id, botAliasId=alias_id),
          lambda a: a["botAliasStatus"] == "Available"
          and a.get("botAliasLocaleSettings", {}).get(_LOCALE, {}).get("codeHookSpecification"),
          "the alias to carry the code hook")

    speech = polly.synthesize_speech(Text="check my account balance", OutputFormat="pcm",
                                     SampleRate="8000", VoiceId="Joanna")["AudioStream"].read()
    answer = runtime.recognize_utterance(
        botId=bot_id, botAliasId=alias_id, localeId=_LOCALE,
        sessionId=ctx.unique_name("sim2real-xsvc-u-"), requestContentType=_AUDIO_TYPE,
        responseContentType="text/plain; charset=utf-8", inputStream=speech,
    )
    state = json.loads(gzip.decompress(base64.b64decode(answer["sessionState"])))
    attrs = state.get("sessionAttributes") or {}
    assert "heard" in attrs, (
        f"the spoken turn came back without the hook's attribute, so the fulfillment function "
        f"was not invoked: intent {state.get('intent', {}).get('name')!r}")
    heard = json.loads(attrs["heard"])
    assert heard["inputMode"] == "Speech", f"the event's inputMode was {heard['inputMode']!r}"
    assert heard["intent"] == "CheckBalance", f"the hook ran for intent {heard['intent']!r}"
    assert heard["listed"] is True, f"the event carried no transcriptions list: {heard!r}"
    rows = heard["rows"]
    assert 1 <= len(rows) <= 3, f"the event listed {len(rows)} transcriptions, expected 1 to 3"
    for i, row in enumerate(rows):
        assert row["kinds"] == {"transcription": "str", "rawTranscription": "str",
                                "transcriptionConfidence": "number"}, (
            f"transcription {i} has field types {row['kinds']!r}")
        assert row["transcription"].strip(), f"transcription {i} is blank: {row!r}"
        assert row["rawTranscription"].strip(), f"rawTranscription {i} is blank: {row!r}"
        assert 0.0 <= row["confidence"] <= 1.0, (
            f"transcription {i} scored {row['confidence']!r}, outside 0 to 1")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
