"""spoken-shake-order-with-an-unsupported-reply-format-is-rejected."""

from __future__ import annotations

import base64
import gzip
import json
import re
import ssl
import struct
import time
import urllib.parse
import zlib

import websocket
from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spoken-shake-order-with-an-unsupported-reply-format-is-rejected"
GROUP = "spoken-dialogue"
SERVICES = ["iam", "lexv2-models", "lexv2-runtime", "polly", "transcribe-streaming"]

_LOCALE = "en_US"
_LEX_PRINCIPAL = "lexv2.amazonaws.com"
_CALLER_RATE = 8000
_REPLY_RATE = 16000
_CALLER_CONTENT_TYPE = (
    "audio/lpcm; sample-rate=8000; sample-size-bits=16; channel-count=1; is-big-endian=false"
)
_CLOSING_TEMPLATE = "Great, one {Flavor} shake is on its way"
_RECOVERY_FLOOR = 0.70
_PROMPT = "Which flavor would you like"
_UNSUPPORTED_REPLY = "audio/flac"
_STILL_BUILDING = ("Creating", "Building", "Processing", "ReadyExpressTesting")
_BOT_BUSY = ("Creating", "Updating", "Versioning", "Deleting")


def _gone_on(undo, *codes: str):
    """A cleanup that runs ``undo()`` and accepts only the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _until(ctx, read, ok, cap_s: float, label: str):
    """Read until ``ok(value)``; raise naming the last value when the budget runs out."""
    budget_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            note = f"{label} did not settle within {budget_s:.0f}s; last read {value!r}"
            if _budget_spent(ctx):
                raise TimeoutError(note)
            raise AssertionError(note)
        time.sleep(2)


def _bot_role(ctx) -> str:
    """A role the bot assumes to voice its replies through Polly."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-shake-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": _LEX_PRINCIPAL},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Description="sim2real spoken shake order bot role",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    speak = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "polly:SynthesizeSpeech", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="speak", PolicyDocument=json.dumps(speak))
    ctx.on_cleanup(
        _gone_on(lambda: iam.delete_role_policy(RoleName=role, PolicyName="speak"), "NoSuchEntity")
    )
    return arn


def _remove_bot(ctx, lex, bot_id: str) -> None:
    """Delete the bot once it is idle and wait until DescribeBot no longer finds it."""

    def status():
        try:
            return lex.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    if _until(ctx, status, lambda s: s not in _BOT_BUSY, 120, "the bot before delete") is None:
        return
    _gone_on(
        lambda: lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True),
        "ResourceNotFoundException",
    )()
    _until(ctx, status, lambda s: s is None, 120, "the bot deletion")


def _shake_bot(ctx, lex) -> tuple[str, str]:
    """A built en_US bot with one OrderShake intent whose closing reply names the flavor."""
    role_arn = _bot_role(ctx)
    bot_id = lex.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-shake-bot-"),
        roleArn=role_arn,
        dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK},
    )["botId"]
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(ctx, lex, b))
    _until(
        ctx,
        lambda: lex.describe_bot(botId=bot_id)["botStatus"],
        lambda s: s != "Creating",
        180,
        "the new bot",
    )
    draft = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lex.create_bot_locale(
        **draft,
        nluIntentConfidenceThreshold=0.40,
        voiceSettings={"voiceId": "Joanna", "engine": "standard"},
    )
    _until(
        ctx,
        lambda: lex.describe_bot_locale(**draft)["botLocaleStatus"],
        lambda s: s != "Creating",
        180,
        "the new locale",
    )
    flavor_type = lex.create_slot_type(
        **draft,
        slotTypeName="ShakeFlavor",
        slotTypeValues=[
            {"sampleValue": {"value": v}} for v in ("chocolate", "vanilla", "strawberry")
        ],
        valueSelectionSetting={"resolutionStrategy": "TopResolution"},
    )["slotTypeId"]
    utterances = [
        {"utterance": u}
        for u in (
            "I want a {Flavor} shake",
            "can I get a {Flavor} milkshake",
            "I would like a shake",
        )
    ]
    closing = {
        "active": True,
        "closingResponse": {
            "allowInterrupt": True,
            "messageGroups": [{"message": {"plainTextMessage": {"value": _CLOSING_TEMPLATE}}}],
        },
    }
    intent_id = lex.create_intent(
        **draft, intentName="OrderShake", sampleUtterances=utterances, intentClosingSetting=closing
    )["intentId"]
    slot_id = lex.create_slot(
        **draft,
        intentId=intent_id,
        slotName="Flavor",
        slotTypeId=flavor_type,
        valueElicitationSetting={
            "slotConstraint": "Required",
            "promptSpecification": {
                "maxRetries": 1,
                "allowInterrupt": True,
                "messageGroups": [{"message": {"plainTextMessage": {"value": _PROMPT}}}],
            },
        },
    )["slotId"]
    lex.update_intent(
        **draft,
        intentId=intent_id,
        intentName="OrderShake",
        sampleUtterances=utterances,
        intentClosingSetting=closing,
        slotPriorities=[{"priority": 1, "slotId": slot_id}],
    )
    lex.build_bot_locale(**draft)
    built = _until(
        ctx,
        lambda: lex.describe_bot_locale(**draft),
        lambda d: d["botLocaleStatus"] not in _STILL_BUILDING,
        600,
        "the locale build",
    )
    assert built["botLocaleStatus"] == "Built", (
        f"the locale build ended {built['botLocaleStatus']!r}: {built.get('failureReasons')!r}"
    )
    aliases = lex.list_bot_aliases(botId=bot_id)["botAliasSummaries"]
    assert len(aliases) == 1 and aliases[0]["botVersion"] == "DRAFT", (
        f"expected the one test alias on DRAFT for a new bot, got {aliases!r}"
    )
    return bot_id, aliases[0]["botAliasId"]


def _spliced_caller_audio(polly) -> bytes:
    """8 kHz caller PCM built from two separately voiced phrases, joined by check-made silence."""

    def voiced(text: str) -> bytes:
        return polly.synthesize_speech(
            Text=text, OutputFormat="pcm", SampleRate=str(_CALLER_RATE), VoiceId="Joey"
        )["AudioStream"].read()

    gap = b"\x00\x00" * (_CALLER_RATE // 4)
    return gap + voiced("I want a") + gap + voiced("pickle shake") + gap * 3


def _unpack(header: str):
    """A Lex runtime header value: base64 of gzip of the text."""
    return gzip.decompress(base64.b64decode(header)).decode("utf-8")


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9']+", text.lower())


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call()`` must raise; a success fails the check."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded, expected a refusal")


def _frame(headers: dict, payload: bytes) -> bytes:
    """One application/vnd.amazon.eventstream message with string-typed headers."""
    head = b"".join(
        struct.pack("!B", len(k)) + k.encode() + b"\x07" + struct.pack("!H", len(v)) + v.encode()
        for k, v in headers.items()
    )
    prelude = struct.pack("!II", 16 + len(head) + len(payload), len(head))
    body = prelude + struct.pack("!I", zlib.crc32(prelude)) + head + payload
    return body + struct.pack("!I", zlib.crc32(body))


def _audio_event(chunk: bytes) -> bytes:
    return _frame(
        {
            ":message-type": "event",
            ":event-type": "AudioEvent",
            ":content-type": "application/octet-stream",
        },
        chunk,
    )


def _transcribe(ctx, pcm: bytes, rate: int) -> str:
    """Final transcript Transcribe streaming hears in ``pcm``, sent over its WebSocket API."""
    base = ctx.service_url(f"wss://transcribestreaming.{ctx.region}.amazonaws.com:8443")
    parts = urllib.parse.urlsplit(base)
    query = urllib.parse.urlencode(
        sorted(
            {"language-code": "en-US", "media-encoding": "pcm", "sample-rate": str(rate)}.items()
        )
    )
    http_scheme = "https" if parts.scheme == "wss" else "http"
    unsigned = AWSRequest(
        method="GET", url=f"{http_scheme}://{parts.netloc}/stream-transcription-websocket?{query}"
    )
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    SigV4QueryAuth(creds, "transcribe", ctx.region, expires=300).add_auth(unsigned)
    signed = urllib.parse.urlsplit(unsigned.url)
    verify = ctx.http_verify
    if verify is False:
        sslopt = {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    elif isinstance(verify, str):
        sslopt = {"ca_certs": verify}
    else:
        sslopt = {}
    ws = websocket.create_connection(
        f"{parts.scheme}://{parts.netloc}{signed.path}?{signed.query}", sslopt=sslopt, timeout=30
    )
    finals: list[str] = []
    try:
        padded = b"\x00\x00" * (rate // 2) + pcm + b"\x00\x00" * rate
        step = rate // 5 * 2  # 100 ms of 16-bit mono samples
        for i in range(0, len(padded), step):
            ws.send_binary(_audio_event(padded[i : i + step]))
            # fixed-wait: a streaming client sends audio near real time, not all at once
            time.sleep(0.05)
        ws.send_binary(_audio_event(b""))
        buffer = EventStreamBuffer()
        deadline = time.monotonic() + 60
        closed = False
        while not closed and time.monotonic() < deadline:
            opcode, data = ws.recv_data(control_frame=True)
            if opcode == websocket.ABNF.OPCODE_CLOSE:
                closed = True
                continue
            if opcode != websocket.ABNF.OPCODE_BINARY:
                continue
            buffer.add_data(data)
            for message in buffer:
                head = dict(message.headers)
                assert head.get(":message-type") == "event", (
                    f"the transcription stream answered {head!r}: {message.payload[:300]!r}"
                )
                if head.get(":event-type") != "TranscriptEvent":
                    continue
                for result in json.loads(message.payload)["Transcript"]["Results"]:
                    if not result["IsPartial"]:
                        finals.append(result["Alternatives"][0]["Transcript"])
        assert closed, "the transcription stream never closed after the end-of-audio event"
    finally:
        ws.close()
    return " ".join(finals)


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A spoken turn asking for an unsupported reply format is refused and starts no session;
    the same turn asking for audio/pcm is answered with a spoken re-prompt for the flavor, since
    "pickle" is no ShakeFlavor value, and Transcribe recovers that prompt from the reply audio.
    """
    lex = ctx.client("lexv2-models")
    runtime = ctx.client("lexv2-runtime")
    bot_id, alias_id = _shake_bot(ctx, lex)
    caller = _spliced_caller_audio(ctx.client("polly"))
    session_id = ctx.unique_name("sim2real-shake-caller-")
    where = {"botId": bot_id, "botAliasId": alias_id, "localeId": _LOCALE, "sessionId": session_id}

    got = _refusal(
        lambda: runtime.recognize_utterance(
            **where,
            requestContentType=_CALLER_CONTENT_TYPE,
            responseContentType=_UNSUPPORTED_REPLY,
            inputStream=caller,
        )
    )
    want = ("ValidationException", f"Unsupported accept header {_UNSUPPORTED_REPLY}")
    assert got == want, (
        f"the turn asking for {_UNSUPPORTED_REPLY!r} answered {got!r}, expected {want!r}"
    )
    unseen = _refusal(lambda: runtime.get_session(**where))
    absent = (
        "ResourceNotFoundException",
        f"The session for user {session_id} doesn\u2019t exist or has expired.",
    )
    assert unseen == absent, (
        f"GetSession after the refused turn answered {unseen!r}, expected {absent!r}"
    )

    turn = runtime.recognize_utterance(
        **where,
        requestContentType=_CALLER_CONTENT_TYPE,
        responseContentType="audio/pcm",
        inputStream=caller,
    )
    reply_pcm = turn["audioStream"].read()
    heard = _words(_unpack(turn["inputTranscript"]))
    assert "shake" in heard, f"the decoded inputTranscript {heard!r} lacks the spoken 'shake'"
    state = json.loads(_unpack(turn["sessionState"]))
    assert state["intent"]["name"] == "OrderShake", f"the intent was {state['intent']['name']!r}"
    filled = (state["intent"].get("slots") or {}).get("Flavor")
    assert filled is None, f"Flavor took {filled!r}; 'pickle' is no ShakeFlavor value"
    action = state["dialogAction"]
    assert (action["type"], action.get("slotToElicit")) == ("ElicitSlot", "Flavor"), (
        f"the dialog action was {action!r}, expected ElicitSlot for Flavor"
    )
    messages = json.loads(_unpack(turn["messages"]))
    assert [m["content"] for m in messages] == [_PROMPT], (
        f"the reply messages were {messages!r}, expected the elicitation prompt {_PROMPT!r}"
    )
    assert turn["contentType"] == "audio/pcm", (
        f"the reply Content-Type was {turn['contentType']!r}, expected 'audio/pcm'"
    )
    held = runtime.get_session(**where)["sessionState"]
    kept = (held["intent"].get("slots") or {}).get("Flavor")
    assert held["dialogAction"]["slotToElicit"] == "Flavor" and kept is None, (
        f"GetSession holds {held!r}, expected Flavor still unfilled and elicited"
    )

    recovered = _words(_transcribe(ctx, reply_pcm, _REPLY_RATE))
    expected = _words(_PROMPT)
    hits = sum(1 for w in expected if w in recovered)
    assert hits / len(expected) >= _RECOVERY_FLOOR, (
        f"Transcribe recovered {hits}/{len(expected)} words of {_PROMPT!r} from the reply audio, "
        f"below {_RECOVERY_FLOOR:.0%}; it heard {' '.join(recovered)!r}"
    )
    assert "pickle" not in recovered, (
        f"the spoken re-prompt repeats the refused value; Transcribe heard {' '.join(recovered)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
