"""speech-reply-without-a-locale-voice-rejected-before-the-hook-runs."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "speech-reply-without-a-locale-voice-rejected-before-the-hook-runs"
GROUP = "code-hook"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_SAID = "book a table for dinner"

# The hook records the response type its event carried, so a turn shows whether it ran.
_HOOK = '''
def handler(event, context):
    intent = event["sessionState"]["intent"]
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": intent["name"], "state": "Fulfilled"},
            "sessionAttributes": {"hookSawReply": event.get("responseContentType", "")},
        },
        "messages": [{"contentType": "PlainText", "content": "Your table is booked."}],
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


def _voice_and_status(models, bot_id):
    """(voiceId, status) of the DRAFT locale; a Failed status reads as Failed."""
    locale = models.describe_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE)
    if locale["botLocaleStatus"] == "Failed":
        return "Failed"
    return (locale.get("voiceSettings") or {}).get("voiceId"), locale["botLocaleStatus"]


def _refusal(call):
    """(code, message) of the error call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _hook_saw(turn):
    """The response type the hook reported from its event for one RecognizeUtterance turn."""
    state = json.loads(gzip.decompress(base64.b64decode(turn["sessionState"])))
    attrs = state.get("sessionAttributes") or {}
    assert "hookSawReply" in attrs, f"the turn carries no hook report: {sorted(attrs)!r}"
    return attrs["hookSawReply"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A turn asking for an audio reply from a locale with no voice is refused before the Lambda
    hook runs and leaves no session; once the locale has a voice the same turn reaches the hook.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/API_runtime_RecognizeUtterance.html
    """
    models = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")
    fn_name, fn_arn = _hook_function(ctx)
    bot_id = _new_bot(ctx, {})
    models.create_intent(
        intentName="ReserveTable", botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
        sampleUtterances=[{"utterance": u} for u in (
            _SAID, "reserve a table", "i need a dinner reservation")],
        fulfillmentCodeHook={"enabled": True})
    _build(ctx, bot_id)
    alias_id = _wire_hook(ctx, bot_id, fn_name, fn_arn)
    target = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}
    plain = "text/plain; charset=utf-8"

    def turn(session, reply_type):
        return runtime.recognize_utterance(
            **target, sessionId=session, requestContentType=plain,
            responseContentType=reply_type, inputStream=_SAID.encode())

    control = turn(ctx.unique_name("sim2real-c-"), plain)
    assert _hook_saw(control) == plain, f"the text reply's hook saw {_hook_saw(control)!r}"

    refused_session = ctx.unique_name("sim2real-r-")
    got = _refusal(lambda: turn(refused_session, "audio/pcm"))
    assert got == ("ValidationException",
                   "Invalid Request: Speech output is not supported without voice settings"), (
        f"an audio reply from a voiceless locale was answered {got!r}")
    gone_code, gone_msg = _refusal(lambda: runtime.get_session(**target, sessionId=refused_session))
    assert gone_code == "ResourceNotFoundException" and refused_session in gone_msg, (
        f"the refused turn's session reads {(gone_code, gone_msg)!r}, expected no session at all")

    models.update_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                             nluIntentConfidenceThreshold=0.4,
                             voiceSettings={"voiceId": "Joanna"})
    _settle(ctx, lambda: _voice_and_status(models, bot_id),
            {("Joanna", "NotBuilt"), ("Joanna", "Built")}, "locale voice update")
    _build(ctx, bot_id)
    spoken = turn(refused_session, "audio/pcm")
    assert _hook_saw(spoken) == "audio/pcm", (
        f"with a voice the same turn's hook saw {_hook_saw(spoken)!r}, expected audio/pcm")
    audio = spoken["audioStream"].read()
    assert spoken["contentType"] == "audio/pcm" and audio, (
        f"the reply came back as {spoken['contentType']!r} with {len(audio)} bytes")
    stored = runtime.get_session(**target, sessionId=refused_session)["sessionState"]
    assert stored["sessionAttributes"] == {"hookSawReply": "audio/pcm"}, (
        f"GetSession reads {stored.get('sessionAttributes')!r} after the accepted turn")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
