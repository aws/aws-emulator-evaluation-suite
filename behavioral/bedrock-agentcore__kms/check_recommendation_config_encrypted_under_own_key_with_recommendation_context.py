"""recommendation-config-encrypted-under-own-key-with-recommendation-context."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommendation-config-encrypted-under-own-key-with-recommendation-context"
GROUP = "kms-encryption"
SERVICES = ["bedrock-agentcore", "kms"]

_CTX = "aws:bedrock-agentcore:recommendationArn"
_ENDED = ("COMPLETED", "FAILED")


def _name(ctx) -> str:
    """Unique recommendation name in the API's character set."""
    return "".join(c if c.isalnum() or c in "_-" else "_"
                   for c in ctx.unique_name("agentcorerecenc"))[:48]


def _key_policy(account: str, region: str) -> str:
    recs = f"arn:aws:bedrock-agentcore:{region}:{account}:recommendation/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "KeyOwner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "RecommendationService", "Effect": "Allow",
             "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account},
                           "ArnLike": {"aws:SourceArn": recs}}},
        ],
    })


def _events_on(trail, key_arn: str) -> list:
    """All CloudTrail event-history records naming ``key_arn``, decoded."""
    out, token = [], None
    while True:
        args = {"LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
                "MaxResults": 50}
        if token:
            args["NextToken"] = token
        page = trail.lookup_events(**args)
        out.extend(json.loads(e["CloudTrailEvent"]) for e in page.get("Events", []))
        token = page.get("NextToken")
        if not token:
            return out


def _generated_for(events: list, rec_arn: str) -> list:
    hits = []
    for e in events:
        context = (e.get("requestParameters") or {}).get("encryptionContext") or {}
        if e.get("eventName") == "GenerateDataKey" and context.get(_CTX) == rec_arn:
            hits.append(e)
    return hits


def _remove(agentcore, rec_id: str) -> None:
    """Let the recommendation end, delete it, then wait for reads to stop finding it."""
    limit = time.monotonic() + 240
    while True:
        try:
            status = agentcore.get_recommendation(recommendationId=rec_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _ENDED:
            break
        if time.monotonic() > limit:
            raise AssertionError(f"recommendation still {status!r}")
        time.sleep(2)
    agentcore.delete_recommendation(recommendationId=rec_id)
    while True:
        try:
            agentcore.get_recommendation(recommendationId=rec_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit + 60:
            raise AssertionError("deleted recommendation still reads")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartRecommendation accepts a customer managed key, the recommendation reports it, and KMS
    records a data key generated under it with the recommendation's ARN as encryption context.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/recommendations-encryption.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    trail = ctx.client("cloudtrail")

    group = ctx.unique_name("/agentcore-kms/rec-enc")
    logs.create_log_group(logGroupName=group, tags={"scenario": CHECK})
    ctx.on_cleanup(lambda: _not_there_ok(lambda: logs.delete_log_group(logGroupName=group)))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["logGroupArn"]

    key_arn = kms.create_key(
        Description=f"customer managed key for {CHECK}", Policy=_key_policy(ctx.account, ctx.region),
        Tags=[{"TagKey": "scenario", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _not_there_ok(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)))

    name = _name(ctx)
    end = dt.datetime.now(dt.timezone.utc)
    made = agentcore.start_recommendation(
        name=name,
        type="SYSTEM_PROMPT_RECOMMENDATION",
        kmsKeyArn=key_arn,
        recommendationConfig={"systemPromptRecommendationConfig": {
            "systemPrompt": {"text": "Help travellers rebook delayed flights in two sentences."},
            "agentTraces": {"cloudwatchLogs": {
                "logGroupArns": [group_arn], "serviceNames": ["agent-rec-enc"],
                "startTime": end - dt.timedelta(days=1), "endTime": end}},
            "evaluationConfig": {"evaluators": [
                {"evaluatorArn": "arn:aws:bedrock-agentcore:::evaluator/Builtin.Helpfulness"}]},
        }},
        tags={"scenario": CHECK},
    )
    rec_id, rec_arn = made["recommendationId"], made["recommendationArn"]
    ctx.on_cleanup(lambda: _remove(agentcore, rec_id))

    read = agentcore.get_recommendation(recommendationId=rec_id)
    assert read.get("kmsKeyArn") == key_arn, (
        f"GetRecommendation reports key {read.get('kmsKeyArn')!r}, expected the check's key"
    )
    prompt = read["recommendationConfig"]["systemPromptRecommendationConfig"]["systemPrompt"]
    assert prompt == {"text": "Help travellers rebook delayed flights in two sentences."}, (
        f"the encrypted configuration read back as {prompt!r}"
    )

    # CloudTrail event history publishes KMS calls minutes after they are made.
    limit = time.monotonic() + min(1200.0, max(60.0, ctx.time_left() - 120.0))
    events = _events_on(trail, key_arn)
    pause = 2.0
    while not _generated_for(events, rec_arn):
        if time.monotonic() > limit:
            seen = sorted({(e.get("eventName"), json.dumps(
                (e.get("requestParameters") or {}).get("encryptionContext"), sort_keys=True))
                for e in events})
            raise AssertionError(
                f"no GenerateDataKey under the key carried the recommendation ARN; saw {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        events = _events_on(trail, key_arn)

    for event in _generated_for(events, rec_arn):
        on = [r.get("ARN") for r in event.get("resources", [])]
        assert key_arn in on, f"GenerateDataKey was recorded against {len(on)} other key(s)"
        assert event.get("errorCode") is None, (
            f"GenerateDataKey for the recommendation failed with {event.get('errorCode')!r}"
        )

    _remove(agentcore, rec_id)


def _not_there_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
