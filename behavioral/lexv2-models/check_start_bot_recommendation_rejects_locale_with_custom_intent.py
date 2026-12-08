"""start-bot-recommendation-rejects-locale-with-custom-intent."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-bot-recommendation-rejects-locale-with-custom-intent"
GROUP = "bot-recommendation"
SERVICES = ["lexv2-models"]

_PREFIX = "conversations"
_FILES = 20
_EXCHANGES_PER_FILE = 60
_TOPICS = [
    ("check the balance on my account", "Your balance is shown on the summary page."),
    ("change my delivery address", "I have updated the delivery address for you."),
    ("cancel my last order", "The last order is now cancelled."),
    ("reset my password", "A reset link is on its way to the address we hold."),
    ("track a parcel", "The parcel is out for delivery today."),
    ("book a table for two", "A table for two is booked for seven."),
]
_IAM_PROPAGATION_WAIT_S = 20
_BOT_WAIT_S = 120
_STOP_WAIT_S = 600
_GONE_WAIT_S = 180
_DONE_WAIT_S = 1500
_ID = re.compile(r"[0-9A-Za-z]{10}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less a margin so the wait fails first."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _poll(probe, done, *, timeout_s: float, what: str, interval_s: float = 2.0, fail=None):
    """Read until done(result); raise at once on fail(result), or naming the last read at the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if done(last):
            return last
        if fail is not None and fail(last):
            raise AssertionError(f"{what} can no longer be reached; read {last!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {timeout_s:.0f}s; last read {last!r}")
        time.sleep(interval_s)


def _transcript(index: int) -> bytes:
    """One customer/agent conversation in the Lex transcript input format."""
    turns = []
    for n in range(_EXCHANGES_PER_FILE):
        ask, answer = _TOPICS[(index + n) % len(_TOPICS)]
        turns.append({"ParticipantId": "C1", "Id": f"t{2 * n}", "Content": f"I would like to {ask}."})
        turns.append({"ParticipantId": "A1", "Id": f"t{2 * n + 1}", "Content": answer})
    doc = {
        "Participants": [
            {"ParticipantId": "A1", "ParticipantRole": "AGENT"},
            {"ParticipantId": "C1", "ParticipantRole": "CUSTOMER"},
        ],
        "Version": "1.1.0",
        "ContentMetadata": {"RedactionTypes": ["PII"], "Output": "Raw"},
        "CustomerMetadata": {"ContactId": f"contact-{index:04d}"},
        "Transcript": turns,
    }
    return json.dumps(doc).encode()


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    keys = [
        {"Key": o["Key"]}
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
        for o in page.get("Contents", [])
    ]
    if keys:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _bot_gone(lex, bot_id: str) -> bool:
    try:
        lex.describe_bot(botId=bot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _delete_bot(ctx, lex, bot_id: str) -> None:
    lex.delete_bot(botId=bot_id, skipResourceInUseCheck=True)
    _poll(lambda: _bot_gone(lex, bot_id), bool, timeout_s=_budget_s(ctx, _GONE_WAIT_S),
          what=f"bot {bot_id} deleted")


def _create_bot(lex, name: str, role_arn: str) -> str:
    """CreateBot with the check's own role."""
    return lex.create_bot(
        botName=name, roleArn=role_arn, dataPrivacy={"childDirected": False},
        idleSessionTTLInSeconds=300, botTags={"sim2real": CHECK},
    )["botId"]


def _recommendation(lex, bot_id: str, rec_id: str) -> dict:
    return lex.describe_bot_recommendation(
        botId=bot_id, botVersion="DRAFT", localeId="en_US", botRecommendationId=rec_id
    )


def _listed(lex, bot_id: str) -> dict:
    found: dict = {}
    kwargs = {"botId": bot_id, "botVersion": "DRAFT", "localeId": "en_US", "maxResults": 10}
    while True:
        page = lex.list_bot_recommendations(**kwargs)
        for s in page["botRecommendationSummaries"]:
            found[s["botRecommendationId"]] = s["botRecommendationStatus"]
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _stop(ctx, lex, bot_id: str, rec_id: str) -> dict:
    """StopBotRecommendation once the job has finished downloading; Stop applies to a Processing job.

    A stop that meets the service's own concurrent update of the job is refused as a conflict and
    resent, at most a few times."""
    running = _poll(lambda: _recommendation(lex, bot_id, rec_id),
                    lambda r: r["botRecommendationStatus"] != "Downloading",
                    timeout_s=_budget_s(ctx, _STOP_WAIT_S), what=f"recommendation {rec_id} downloaded")
    assert running["botRecommendationStatus"] == "Processing", (
        f"the job left Downloading as {running['botRecommendationStatus']!r}, not Processing: "
        f"{running.get('failureReasons')!r}")
    optlock = ("Failed to Update the resource due to OptLock failure. This means that there was a "
               "concurrent request that updated the resource.")
    for attempt in range(5):
        try:
            return lex.stop_bot_recommendation(
                botId=bot_id, botVersion="DRAFT", localeId="en_US", botRecommendationId=rec_id)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) != ("ConflictException", optlock) or attempt == 4:
                raise
            time.sleep(2 * 2 ** attempt)
    raise AssertionError("unreachable")


def _stopped(ctx, lex, bot_id: str, rec_id: str) -> str:
    final = _poll(lambda: _recommendation(lex, bot_id, rec_id),
                  lambda r: r["botRecommendationStatus"] == "Stopped",
                  fail=lambda r: r["botRecommendationStatus"] in ("Failed", "Available"),
                  timeout_s=_budget_s(ctx, _STOP_WAIT_S), what=f"recommendation {rec_id} Stopped")
    return final["botRecommendationStatus"]


def _stop_until_stopped(ctx, lex, bot_id: str, rec_id: str) -> None:
    """Stop a job that is still running and wait until it is Stopped."""
    status = _recommendation(lex, bot_id, rec_id)["botRecommendationStatus"]
    if status in ("Stopped", "Failed", "Available"):
        return
    if status != "Stopping":
        _stop(ctx, lex, bot_id, rec_id)
    _stopped(ctx, lex, bot_id, rec_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBotRecommendation refuses a locale that already holds a custom intent and starts nothing;
    once that intent is deleted the identical request is accepted.

    Reference: https://docs.aws.amazon.com/lexv2/latest/dg/designing-import.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lex = ctx.client("lexv2-models")

    role = ctx.unique_name("sim2real-behav-lexrej-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lexv2.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    bucket = ctx.unique_name("sim2real-behav-lexrej-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for i in range(_FILES):
        s3.put_object(Bucket=bucket, Key=f"{_PREFIX}/conversation-{i:03d}.json",
                      Body=_transcript(i), ContentType="application/json")
    read = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="transcript-read", PolicyDocument=json.dumps(read))

    bot_id = _create_bot(lex, ctx.unique_name("sim2real-behav-lexrej-bot-"), role_arn)
    ctx.on_cleanup(_teardown(lambda: _delete_bot(ctx, lex, bot_id), "ResourceNotFoundException"))
    assert _ID.fullmatch(bot_id), f"CreateBot minted a {len(bot_id)}-character bot id, not 10 alphanumerics"
    _poll(lambda: lex.describe_bot(botId=bot_id)["botStatus"], lambda s: s == "Available",
          timeout_s=_budget_s(ctx, _BOT_WAIT_S), what="bot Available")
    lex.create_bot_locale(botId=bot_id, botVersion="DRAFT", localeId="en_US",
                          nluIntentConfidenceThreshold=0.4)
    _poll(lambda: lex.describe_bot_locale(botId=bot_id, botVersion="DRAFT",
                                          localeId="en_US")["botLocaleStatus"],
          lambda s: s == "NotBuilt", timeout_s=_budget_s(ctx, _BOT_WAIT_S),
          what="locale NotBuilt")
    intent_id = lex.create_intent(
        botId=bot_id, botVersion="DRAFT", localeId="en_US", intentName="CheckBalance",
        sampleUtterances=[{"utterance": "what is my balance"}],
    )["intentId"]
    assert _ID.fullmatch(intent_id), f"CreateIntent minted a {len(intent_id)}-character intent id"

    source = {"s3BucketTranscriptSource": {
        "s3BucketName": bucket, "pathFormat": {"objectPrefixes": [_PREFIX]},
        "transcriptFormat": "Lex"}}

    def start():
        return lex.start_bot_recommendation(
            botId=bot_id, botVersion="DRAFT", localeId="en_US", transcriptSourceSetting=source)

    try:
        refused = start()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda rid=refused["botRecommendationId"]:
                       _stop_until_stopped(ctx, lex, bot_id, rid))
        raise AssertionError(f"a locale holding a custom intent accepted a recommendation: {refused!r}")
    assert got == ("ValidationException", "Bot recommendation requests aren't supported when the "
                   "locale contains an intent other than the FallbackIntent."), f"refusal was {got!r}"
    assert _listed(lex, bot_id) == {}, "the refused request left a recommendation behind"

    lex.delete_intent(intentId=intent_id, botId=bot_id, botVersion="DRAFT", localeId="en_US")
    # fixed-wait: STS takes a new role's trust policy into use with no readable signal, and the
    # recommendation assumes the role asynchronously, so a refusal there cannot be retried.
    time.sleep(_IAM_PROPAGATION_WAIT_S)
    later = _listed(lex, bot_id)
    assert later == {}, f"after the intent is deleted the locale lists {len(later)} recommendations"
    started = start()
    rec_id = started["botRecommendationId"]
    ctx.on_cleanup(lambda: _stop_until_stopped(ctx, lex, bot_id, rec_id))
    assert started["transcriptSourceSetting"] == source, (
        f"the accepted start echoed {started['transcriptSourceSetting']!r}, sent {source!r}")
    listed = _poll(lambda: _listed(lex, bot_id), lambda m: rec_id in m,
                   timeout_s=_budget_s(ctx, _BOT_WAIT_S), what="recommendation listed")
    # The refusal started nothing: the only recommendation the locale ever lists is the accepted one.
    assert set(listed) == {rec_id}, f"the emptied locale lists {len(listed)} recommendations, expected 1"
    assert _ID.fullmatch(rec_id), f"recommendation id is {len(rec_id)} characters, not 10 alphanumerics"
    _poll(lambda: _recommendation(lex, bot_id, rec_id),
          lambda r: r["botRecommendationStatus"] == "Available",
          fail=lambda r: r["botRecommendationStatus"] in ("Failed", "Stopped"),
          timeout_s=_budget_s(ctx, _DONE_WAIT_S), what=f"recommendation {rec_id} Available")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
