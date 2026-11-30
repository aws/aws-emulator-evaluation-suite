"""code-hook-event-input-mode-follows-how-the-utterance-arrived."""
from __future__ import annotations

import base64
import gzip
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-hook-event-input-mode-follows-how-the-utterance-arrived"
GROUP = "code-hook-event"
SERVICES = ["lambda", "lexv2-models", "lexv2-runtime"]

_LOCALE = "en_US"
_INTENT = "CheckBalance"
_ASK = "check my balance"
_TEXT_REPLY = "text/plain; charset=utf-8"

# Fulfillment code: reports the input mode, response content type and transcript Lex handed it.
_FULFILLER = '''
def handler(event, context):
    state = event["sessionState"]
    attrs = {
        "mode": str(event.get("inputMode")),
        "reply": str(event.get("responseContentType")),
        "heard": str(event.get("inputTranscript")),
        "source": str(event.get("invocationSource")),
    }
    return {
        "sessionState": {
            "dialogAction": {"type": "Close"},
            "intent": {"name": state["intent"]["name"], "state": "Fulfilled"},
            "sessionAttributes": attrs,
        },
        "messages": [{"contentType": "PlainText", "content": "mode " + attrs["mode"]}],
    }
'''


def _undo(fn, *gone):
    """A cleanup that runs fn() and treats only the resource's own not-found codes as done."""

    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    Raises if it is still coming back when ``budget_s`` runs out: declare it in
    cleanup.leftovers rather than pretend it converged.
    """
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _bound(ctx, cap_s):
    """How long a wait may run: at most cap_s, inside what is left of the check, never below 15 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(15.0, min(cap_s, left - 20.0))


def _settle(ctx, read, wanted, what, cap_s=240):
    """Poll read() until it lands in wanted; raise naming the last value otherwise."""
    deadline = time.monotonic() + _bound(ctx, cap_s)
    while True:
        seen = read()
        if seen in wanted:
            return seen
        assert seen != "Failed", f"{what} went to 'Failed' instead of {sorted(wanted)}"
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} is still {seen!r}; wanted one of {sorted(wanted)}")
        time.sleep(2)


def _trusting_role(ctx, principal, stem):
    """A tagged role with no permissions that the given service principal may assume."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{stem}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _while_role_settles(ctx, call, what):
    """Run call(), retrying with backoff while a just-created role is not yet usable."""
    deadline = time.monotonic() + _bound(ctx, 90)
    pause = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidParameterValueException",
                                                       "ValidationException"):
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{what}: the new role was not usable after 10 attempts")


def _fulfiller(ctx):
    """The fulfillment function; its role grants nothing, so it writes no logs."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role_arn = _trusting_role(ctx, "lambda.amazonaws.com", "lexfn")
    name = ctx.unique_name("sim2real-xsvc-lexfn-")
    ctx.on_cleanup(lambda n=name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("fulfil.py", _FULFILLER)
    arn = _while_role_settles(ctx, lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Handler="fulfil.handler", Role=role_arn,
        Code={"ZipFile": buf.getvalue()}, Timeout=10, MemorySize=128,
        Tags={"sim2real": CHECK})["FunctionArn"], f"function {name}")
    ctx.on_cleanup(_undo(lambda n=name: lam.delete_function(FunctionName=n),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _drop_bot(ctx, lm, bot_id):
    """Delete the bot and wait until it is gone, so the roles it used outlive it."""
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _bound(ctx, 45)
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the bot is still {status!r} after DeleteBot")
        time.sleep(2)


def _draft_alias_id(lm, bot_id):
    """The one alias that serves the DRAFT version, read across every page."""
    ids, token = [], None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        ids += [a["botAliasId"] for a in page["botAliasSummaries"] if a.get("botVersion") == "DRAFT"]
        token = page.get("nextToken")
        if not token:
            return ids




def _wired_bot(ctx):
    """A built bot whose one intent is fulfilled by the check's own function, through DRAFT."""
    lm = ctx.client("lexv2-models")
    lam = ctx.client("lambda")
    bot_role = _trusting_role(ctx, "lexv2.amazonaws.com", "lexbot")
    fn_name, fn_arn = _fulfiller(ctx)
    bot_name = ctx.unique_name("sim2real-xsvc-lexbot-")
    bot_id = _while_role_settles(ctx, lambda: lm.create_bot(
        botName=bot_name, roleArn=bot_role, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK})["botId"], f"bot {bot_name}")
    ctx.on_cleanup(lambda b=bot_id: _drop_bot(ctx, lm, b))
    _settle(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")
    lm.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId=_LOCALE,
                         nluIntentConfidenceThreshold=0.40)
    locale = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    _settle(ctx, lambda: lm.describe_bot_locale(**locale)["botLocaleStatus"], {"NotBuilt"},
            "locale")
    lm.create_intent(**locale, intentName=_INTENT,
                     sampleUtterances=[{"utterance": u} for u in (
                         _ASK, "what is my balance", "show my account balance")],
                     fulfillmentCodeHook={"enabled": True})
    lm.build_bot_locale(**locale)
    _settle(ctx, lambda: lm.describe_bot_locale(**locale)["botLocaleStatus"], {"Built"},
            "locale build", cap_s=420)
    aliases = _draft_alias_id(lm, bot_id)
    assert len(aliases) == 1, f"a new bot has {len(aliases)} DRAFT aliases, expected 1"
    alias_id = aliases[0]
    partition = fn_arn.split(":")[1]
    lam.add_permission(
        FunctionName=fn_name, StatementId="lex-draft-alias", Action="lambda:InvokeFunction",
        Principal="lexv2.amazonaws.com", SourceAccount=ctx.account,
        SourceArn=f"arn:{partition}:lex:{ctx.region}:{ctx.account}:bot-alias/{bot_id}/{alias_id}")
    alias = lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias_id, botAliasName=alias["botAliasName"], botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True, "codeHookSpecification": {
            "lambdaCodeHook": {"lambdaARN": fn_arn, "codeHookInterfaceVersion": "1.0"}}}})
    _settle(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias_id)["botAliasStatus"],
            {"Available"}, "alias")
    return {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE}


def _unpack(value):
    """A RecognizeUtterance header value: gzip-compressed, then base64-encoded JSON."""
    return json.loads(gzip.decompress(base64.b64decode(value)))


def _spoken(ctx, phrase):
    """16 kHz mono 16-bit PCM of the phrase, the raw audio Lex accepts as audio/l16."""
    polly = ctx.client("polly")
    speech = polly.synthesize_speech(Text=phrase, OutputFormat="pcm", SampleRate="16000",
                                     VoiceId="Joanna", Engine="standard")
    return speech["AudioStream"].read()


def _utterance_state(lr, bot, session, content_type, body):
    reply = lr.recognize_utterance(**bot, sessionId=session, requestContentType=content_type,
                                   responseContentType=_TEXT_REPLY, inputStream=body)
    reply["audioStream"].read()
    return _unpack(reply["sessionState"])


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The event Lex sends a code hook names the input mode: Text for typed input on either
    runtime call, Speech for audio, with the response content type the caller asked for.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/lambda-input-format.html
    """
    lr = ctx.client("lexv2-runtime")
    bot = _wired_bot(ctx)

    typed = lr.recognize_text(**bot, sessionId=ctx.unique_name("sim2real-sess-"), text=_ASK)
    attrs = typed["sessionState"]["sessionAttributes"]
    assert attrs == {"mode": "Text", "reply": _TEXT_REPLY, "heard": _ASK,
                     "source": "FulfillmentCodeHook"}, (
        f"for RecognizeText the hook saw {attrs!r}, expected inputMode Text and the typed text"
    )

    posted = _utterance_state(lr, bot, ctx.unique_name("sim2real-sess-"), _TEXT_REPLY,
                              _ASK.encode())
    attrs = posted["sessionAttributes"]
    assert attrs == {"mode": "Text", "reply": _TEXT_REPLY, "heard": _ASK,
                     "source": "FulfillmentCodeHook"}, (
        f"for RecognizeUtterance with a text/plain body the hook saw {attrs!r}, expected Text"
    )

    audio = _spoken(ctx, _ASK)
    said = _utterance_state(lr, bot, ctx.unique_name("sim2real-sess-"),
                            "audio/l16; rate=16000; channels=1", audio)
    assert (said["intent"]["name"], said["intent"]["state"]) == (_INTENT, "Fulfilled"), (
        f"the spoken turn ended in intent {said.get('intent')!r}, expected {_INTENT} Fulfilled"
    )
    attrs = said["sessionAttributes"]
    assert (attrs.get("mode"), attrs.get("reply"), attrs.get("source")) == (
        "Speech", _TEXT_REPLY, "FulfillmentCodeHook"), (
        f"for an audio/l16 body the hook saw {attrs!r}, expected inputMode Speech"
    )
    assert "balance" in attrs.get("heard", "").lower(), (
        f"for the spoken turn the hook was given transcript {attrs.get('heard')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
