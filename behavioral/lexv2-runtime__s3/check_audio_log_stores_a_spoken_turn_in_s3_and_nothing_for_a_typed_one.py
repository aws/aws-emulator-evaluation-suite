"""audio-log-stores-a-spoken-turn-in-s3-and-nothing-for-a-typed-one."""
from __future__ import annotations

import base64
import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "audio-log-stores-a-spoken-turn-in-s3-and-nothing-for-a-typed-one"
GROUP = "conversation-logs"
SERVICES = ["lexv2-runtime", "s3"]

_LOCALE = "en_US"
_INTENT = "TrackParcel"
_PHRASES = ["track my parcel", "where is my parcel", "find my package"]
_PREFIX = "spoken"


def _left(ctx, cap_s: float) -> float:
    """A wait capped by the check's remaining budget, never under a small floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 45.0))


def _undo(fn, *gone):
    """Cleanup that calls fn(); the resource's not-found codes count as deleted, all else raises."""

    def call():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _wait_for(ctx, read, want, label, cap_s=240.0):
    """Read until the value is one of ``want``; a Failed value or the deadline raises."""
    stop = time.monotonic() + _left(ctx, cap_s)
    seen = None
    while True:
        seen = read()
        if seen in want:
            return seen
        assert seen != "Failed", f"{label} reached Failed"
        if time.monotonic() > stop:
            raise AssertionError(f"{label} stayed {seen!r}, waiting for {sorted(want)!r}")
        time.sleep(2)


def _with_new_role(ctx, call, code, label):
    """Run call(), retrying the refusal a just-created role gets until IAM has propagated it."""
    pause, last = 1.0, None
    for _ in range(9):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
            last = exc.response["Error"]["Message"]
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    raise AssertionError(f"{label} kept refusing the new role: {last!r}")


def _service_role(ctx, service, label):
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _remove_bot(lm, bot_id, cap_s=180.0):
    """DeleteBot once the bot has left a transitional state, then wait until it is not found."""
    stop = time.monotonic() + cap_s
    while True:
        try:
            status = lm.describe_bot(botId=bot_id)["botStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("Creating", "Versioning", "Importing", "Updating"):
            break
        if time.monotonic() > stop:
            raise AssertionError(f"bot still {status!r} after {cap_s}s; not deleted")
        time.sleep(2)
    try:
        lm.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while time.monotonic() < stop:
        try:
            lm.describe_bot(botId=bot_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"bot still described {cap_s}s after its delete")


def _draft_alias(lm, bot_id):
    """The alias every new bot gets on its DRAFT version."""
    token = None
    while True:
        page = lm.list_bot_aliases(botId=bot_id, **({"nextToken": token} if token else {}))
        for entry in page["botAliasSummaries"]:
            if entry.get("botAliasName") == "TestBotAlias":
                return entry["botAliasId"]
        token = page.get("nextToken")
        if not token:
            raise AssertionError("the bot has no TestBotAlias")


def _empty_and_delete(s3, bucket):
    """Delete every object in the bucket, then the bucket."""
    try:
        token = None
        while True:
            page = s3.list_objects_v2(Bucket=bucket, **({"ContinuationToken": token}
                                                        if token else {}))
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            token = page.get("NextContinuationToken")
            if not token:
                break
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _keys_naming(s3, bucket, session):
    """Keys under the audio-log prefix that contain the session id."""
    found, token = [], None
    while True:
        page = s3.list_objects_v2(Bucket=bucket, Prefix=_PREFIX,
                                  **({"ContinuationToken": token} if token else {}))
        found += [o["Key"] for o in page.get("Contents", []) if session in o["Key"]]
        token = page.get("NextContinuationToken")
        if not token:
            return found


def _unpack(header):
    """A RecognizeUtterance header value: base64 of gzip of JSON."""
    return json.loads(gzip.decompress(base64.b64decode(header)))


@tags("axis:negative-delivery", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An alias with audio logs enabled stores a RecognizeUtterance turn's audio in its S3 bucket
    under the configured prefix, and stores no audio for a RecognizeText turn on the same alias.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/conversation-logs.html
    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/conversation-logs-s3.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    polly = ctx.client("polly")
    lm = ctx.client("lexv2-models")
    lr = ctx.client("lexv2-runtime")

    bucket = ctx.unique_name("sim2real-xsvc-lex-audio-").lower()
    placement = ({} if ctx.region == "us-east-1"
                 else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real",
                                                               "Value": CHECK}]})

    bot_role = _service_role(ctx, "lexv2.amazonaws.com", "audio-bot")
    role_name = bot_role.rsplit("/", 1)[-1]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:PutObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role_name, PolicyName="audio-logs",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role_name,
                                                        PolicyName="audio-logs"),
                         "NoSuchEntity"))

    bot_id = _with_new_role(ctx, lambda: lm.create_bot(
        botName=ctx.unique_name("sim2real-xsvc-audio-bot-"), roleArn=bot_role,
        dataPrivacy={"childDirected": False}, idleSessionTTLInSeconds=300,
        botTags={"sim2real": CHECK})["botId"], "ValidationException", "CreateBot")
    ctx.on_cleanup(lambda b=bot_id: _remove_bot(lm, b))
    _wait_for(ctx, lambda: lm.describe_bot(botId=bot_id)["botStatus"], {"Available"}, "bot")

    loc = {"botId": bot_id, "botVersion": "DRAFT", "localeId": _LOCALE}
    lm.create_bot_locale(**loc, nluIntentConfidenceThreshold=0.40)
    _wait_for(ctx, lambda: lm.describe_bot_locale(**loc)["botLocaleStatus"], {"NotBuilt"},
              "locale")
    lm.create_intent(**loc, intentName=_INTENT,
                     sampleUtterances=[{"utterance": p} for p in _PHRASES])
    lm.build_bot_locale(**loc)
    _wait_for(ctx, lambda: lm.describe_bot_locale(**loc)["botLocaleStatus"], {"Built"},
              "locale build", cap_s=480.0)

    alias = _draft_alias(lm, bot_id)
    lm.update_bot_alias(
        botId=bot_id, botAliasId=alias, botAliasName="TestBotAlias", botVersion="DRAFT",
        botAliasLocaleSettings={_LOCALE: {"enabled": True}},
        conversationLogSettings={"audioLogSettings": [{"enabled": True, "destination": {
            "s3Bucket": {"s3BucketArn": f"arn:aws:s3:::{bucket}", "logPrefix": _PREFIX}}}]})
    _wait_for(ctx, lambda: lm.describe_bot_alias(botId=bot_id, botAliasId=alias)
              ["botAliasStatus"], {"Available"}, "alias")

    speech = polly.synthesize_speech(Text=_PHRASES[0], OutputFormat="pcm", SampleRate="16000",
                                     VoiceId="Joanna")["AudioStream"].read()
    where = {"botId": bot_id, "botAliasId": alias, "localeId": _LOCALE}
    spoken = ctx.unique_name("spoken-")
    turn = lr.recognize_utterance(**where, sessionId=spoken,
                                  requestContentType="audio/l16; rate=16000; channels=1",
                                  responseContentType="text/plain; charset=utf-8",
                                  inputStream=speech)
    matched = _unpack(turn["sessionState"])["intent"]["name"]
    assert matched == _INTENT, f"the spoken turn matched {matched!r}, expected {_INTENT!r}"

    request_id = turn["ResponseMetadata"]["RequestId"]
    began = time.monotonic()
    stop = began + _left(ctx, 240.0)
    while True:
        stored = _keys_naming(s3, bucket, spoken)
        if stored:
            break
        if time.monotonic() > stop:
            raise AssertionError("no audio object under the prefix named the spoken session")
        time.sleep(2)
    latency = time.monotonic() - began
    want = f"{_PREFIX}/{_LOCALE}/{spoken}/{request_id}.wav"
    assert stored == [want], (
        f"the spoken session's audio keys are {stored!r}, expected one key {want!r}")
    head = s3.get_object(Bucket=bucket, Key=want)["Body"].read()[:12]
    assert (head[:4], head[8:12]) == (b"RIFF", b"WAVE"), (
        f"the stored audio starts {head!r}, not a RIFF WAVE header")

    typed = ctx.unique_name("typed-")
    text_turn = lr.recognize_text(**where, sessionId=typed, text=_PHRASES[0])
    assert text_turn["sessionState"]["intent"]["name"] == _INTENT, (
        f"the typed turn matched {text_turn['sessionState']['intent']['name']!r}")
    stop = time.monotonic() + max(10.0, 3 * latency)
    while True:
        extra = _keys_naming(s3, bucket, typed)
        if extra or time.monotonic() >= stop:
            break
        time.sleep(2)
    assert extra == [], f"the typed turn stored audio objects {extra!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
