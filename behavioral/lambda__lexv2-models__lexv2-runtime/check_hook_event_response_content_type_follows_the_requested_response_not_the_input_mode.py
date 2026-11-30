"""hook-event-response-content-type-follows-the-requested-response-not-the-input-mode."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hook-event-response-content-type-follows-the-requested-response-not-the-input-mode"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_SPOKEN = "where is my parcel"

# The hook reports the input mode and response content type its event carried.
_HOOK = '''
def handler(event, context):
    intent = event["sessionState"]["intent"]
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "state": "Fulfilled"},
            "sessionAttributes": {
                "seenMode": event.get("inputMode", ""),
                "seenResponseType": event.get("responseContentType", ""),
            },
        },
        "messages": [{"contentType": "PlainText", "content": "Your parcel is on its way."}],
    }
'''


def _gone_ok(undo, *absent_codes):
    """Cleanup calling undo(); a delete fails loudly unless AWS says the resource is absent."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _window(ctx, cap_s, floor_s=20.0):
    """A wait bound: cap_s, cut to what the check has left, never under floor_s."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 40.0))


def _settle(ctx, read, goal, what, cap_s=240.0):
    """Read until read() lands in goal; a Failed status or the deadline raises with the last value."""
    stop = time.monotonic() + _window(ctx, cap_s)
    while True:
        value = read()
        if value in goal:
            return value
        assert value != "Failed", f"{what} went to Failed while waiting for {sorted(goal)}"
        if time.monotonic() > stop:
            raise AssertionError(f"{what} stayed {value!r}; wanted one of {sorted(goal)}")
        time.sleep(2)


def _while_role_settles(ctx, call, codes, what):
    """Run call(), retrying with backoff while a role it was handed is still propagating."""
    stop = time.monotonic() + _window(ctx, 90.0)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or time.monotonic() > stop:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{what}: the new role was still not usable after 10 attempts")


def _service_role(ctx, principal, prefix, actions=()):
    """A tagged role only principal may assume, with an inline grant of actions if any."""
    iam = ctx.client("iam")
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    if actions:
        grant = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": list(actions), "Resource": "*"}]}
        iam.put_role_policy(RoleName=role, PolicyName="grant", PolicyDocument=json.dumps(grant))
        ctx.on_cleanup(_gone_ok(
            lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _hook_function(ctx):
    """The code hook: a function whose role grants nothing, so it never writes a log group."""
    lam = ctx.client("lambda")
    role_arn = _service_role(ctx, "lambda.amazonaws.com", "sim2real-xsvc-hookrole-")
    package = io.BytesIO()
    with zipfile.ZipFile(package, "w") as zf:
        zf.writestr("hook.py", _HOOK)
    name = ctx.unique_name("sim2real-xsvc-hook-")
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="hook.handler", Role=role_arn,
        Code={"ZipFile": package.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], ("InvalidParameterValueException",), "hook")
    ctx.on_cleanup(_gone_ok(lambda n=name: lam.delete_function(FunctionName=n),
                            "ResourceNotFoundException"))
    _settle(ctx, lambda: lam.get_function_configuration(FunctionName=name)["State"],
            {"Active"}, "hook function state", cap_s=120.0)
    return name, arn


def _drop_bot(ctx, models, bot_id):
    """Delete the bot and read until it is gone, so the roles it uses outlive it."""
    models.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    stop = time.monotonic() + _window(ctx, 90.0)
    while True:
        try:
            models.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("the bot was still described after DeleteBot")
        time.sleep(2)


def _new_bot(ctx, locale_extra):
    """A bot with one DRAFT en_US locale, created with locale_extra and deleted at cleanup."""
    models = ctx.client("lexv2-models")
    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "sim2real-xsvc-botrole-",
                             ("polly:SynthesizeSpeech",))
    bot_name = ctx.unique_name("sim2real-xsvc-bot-")
    bot_id = _while_role_settles(ctx, lambda: models.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"],
        ("ValidationException",), "bot")
    ctx.on_cleanup(_gone_ok(lambda b=bot_id: _drop_bot(ctx, models, b),
                            "ResourceNotFoundException"))
    _settle(ctx, lambda: models.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    models.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                             nluIntentConfidenceThreshold=0.4, **locale_extra)
    _settle(ctx, lambda: models.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"NotBuilt"}, "locale")
    return bot_id


def _build(ctx, bot_id):
    """Build the DRAFT locale and wait for Built."""
    models = ctx.client("lexv2-models")
    models.build_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    _settle(ctx, lambda: models.describe_bot_locale(
        botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)["botLocaleStatus"],
        {"Built"}, "locale build", cap_s=420.0)


def _wire_hook(ctx, bot_id, fn_name, fn_arn):
    """Point the bot's DRAFT alias at the hook; only that alias may invoke the function."""
    models = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    drafts, token = [], None
    while True:
        page = models.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        drafts += [s for s in page["botAliasSummaries"] if s.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            break
    assert len(drafts) == 1, f"a new bot lists {len(drafts)} DRAFT aliases, expected 1"
    alias = models.describe_bot_alias(botId=bot_id, botAliasId=drafts[0]["botAliasId"])
    alias_id = alias["botAliasId"]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:aws:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    models.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"],
        botVersion="DRAFT", botAliasLocaleSettings={_LOCALE: {
            "enabled": True, "codeHookSpecification": {"lambdaCodeHook": {
                "lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: models.describe_bot_alias(
        botId=bot_id, botAliasId=alias_id)["botAliasStatus"], {"Available"}, "alias")
    return alias_id


def _parcel_bot(ctx):
    """A built bot with a voice, whose one intent is fulfilled by the hook."""
    models = ctx.client("lexv2-models")
    bot_id = _new_bot(ctx, {"voiceSettings": {"voiceId": "Joanna"}})
    models.create_intent(
        intentName="TrackParcel", botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        sampleUtterances=[{"utterance": u} for u in (
            _SPOKEN, "track my parcel", "where is my package", "has my parcel shipped")],
        fulfillmentCodeHook={"enabled": True})
    _build(ctx, bot_id)
    return bot_id


def _unpack(header):
    """A RecognizeUtterance JSON header: gzip, then base64."""
    return json.loads(gzip.decompress(base64.b64decode(header)))


def _seen(attrs):
    """(inputMode, responseContentType) the hook reported from its event."""
    assert "seenMode" in attrs, f"the turn carries no hook report: attributes {sorted(attrs)!r}"
    return attrs["seenMode"], attrs["seenResponseType"]


def _media(content_type):
    """The media type of a content type, without parameters and case."""
    return content_type.split(";")[0].strip().lower()


def _mpeg_frame_at_start(audio):
    """True when audio opens with an MPEG audio frame sync, after an ID3v2 tag if it has one."""
    at = 0
    if audio[:3] == b"ID3" and len(audio) >= 10:
        at = 10 + ((audio[6] & 0x7F) << 21 | (audio[7] & 0x7F) << 14
                   | (audio[8] & 0x7F) << 7 | (audio[9] & 0x7F))
    return len(audio) >= at + 2 and audio[at] == 0xFF and audio[at + 1] & 0xE0 == 0xE0


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The hook event's responseContentType is the response type the caller asked for, and
    inputMode is how the utterance arrived: spoken input with a text reply is text/plain.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    runtime = ctx.client("lexv2-runtime")
    polly = ctx.client("polly")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id = _parcel_bot(ctx)
    alias_id = _wire_hook(ctx, bot_id, fn_name, fn_arn)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    plain = "text/plain; charset=utf-8"

    typed = runtime.recognize_text(**target, sessionId=ctx.unique_name("sim2real-t-"),
                                   text=_SPOKEN)
    mode, reply = _seen(typed["sessionState"].get("sessionAttributes") or {})
    assert (mode, _media(reply)) == ("Text", "text/plain"), (
        f"RecognizeText's hook event carried {(mode, reply)!r}")

    def utterance(content_type, body, reply_type):
        turn = runtime.recognize_utterance(
            **target, sessionId=ctx.unique_name("sim2real-u-"), requestContentType=content_type,
            responseContentType=reply_type, inputStream=body)
        audio = turn["audioStream"].read()
        return _seen(_unpack(turn["sessionState"]).get("sessionAttributes") or {}), turn, audio

    got, turn, audio = utterance(plain, _SPOKEN.encode(), "audio/pcm")
    assert got == ("Text", "audio/pcm"), f"typed input with a pcm reply gave the hook {got!r}"
    # 16-bit samples: a spoken sentence is whole samples and well over a quarter second.
    assert turn["contentType"] == "audio/pcm" and len(audio) % 2 == 0 and len(audio) >= 8000, (
        f"the spoken reply came back as {turn['contentType']!r} with {len(audio)} bytes")

    speech = polly.synthesize_speech(Text=_SPOKEN, OutputFormat="pcm", SampleRate="16000",
                                     VoiceId="Joanna")["AudioStream"].read()
    assert speech, "the synthesized utterance was empty"
    pcm_in = "audio/l16; rate=16000; channels=1"
    (mode, reply), turn, audio = utterance(pcm_in, speech, plain)
    assert (mode, _media(reply)) == ("Speech", "text/plain"), (
        f"spoken input with a text reply gave the hook {(mode, reply)!r}")
    assert audio == b"", f"a text reply carried {len(audio)} audio bytes"
    got, turn, audio = utterance(pcm_in, speech, "audio/mpeg")
    assert got == ("Speech", "audio/mpeg"), f"spoken input with an mpeg reply gave {got!r}"
    assert turn["contentType"] == "audio/mpeg" and _mpeg_frame_at_start(audio), (
        f"the mpeg reply came back as {turn['contentType']!r}, {len(audio)} bytes opening "
        f"{audio[:4].hex()!r}, not an MPEG audio frame")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
