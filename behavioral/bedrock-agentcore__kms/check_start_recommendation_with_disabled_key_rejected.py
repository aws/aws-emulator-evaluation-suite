"""start-recommendation-with-disabled-key-rejected."""
from __future__ import annotations

import datetime as dt
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-recommendation-with-disabled-key-rejected"
GROUP = "kms-encryption"
SERVICES = ["bedrock-agentcore", "kms"]

_DONE = ("COMPLETED", "FAILED")


def _rec_name(ctx) -> str:
    """A unique recommendation name in the characters the API accepts."""
    raw = ctx.unique_name("agentcorerecoff")
    return "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in raw)[:48]


def _policy_for(account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAccount", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "RecommendationWorkflow", "Effect": "Allow",
             "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _refused(fn):
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _wait_key(kms, key_arn: str, wanted: str) -> None:
    limit = time.monotonic() + 60
    while (state := kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]) != wanted:
        if time.monotonic() > limit:
            raise AssertionError(f"key stayed {state!r}, wanted {wanted!r}")
        time.sleep(2)


def _listed_names(agentcore) -> set:
    seen, token = set(), None
    while True:
        page = agentcore.list_recommendations(**({"nextToken": token} if token else {}))
        seen.update(r["name"] for r in page.get("recommendationSummaries", []))
        token = page.get("nextToken")
        if not token:
            return seen


def _drop_recommendation(agentcore, rec_id: str) -> None:
    """Wait for the recommendation to finish, delete it, and wait until it no longer reads."""
    limit = time.monotonic() + 240
    while True:
        try:
            status = agentcore.get_recommendation(recommendationId=rec_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _DONE:
            break
        if time.monotonic() > limit:
            raise AssertionError(f"recommendation still {status!r} at teardown")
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
            raise AssertionError("recommendation still readable after delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartRecommendation naming a disabled customer managed key fails validation and creates no
    recommendation; with the key enabled again the identical request succeeds bound to the key.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/recommendations-encryption.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    group = ctx.unique_name("/agentcore-kms/rec-kms-off")
    logs.create_log_group(logGroupName=group, tags={"scenario": CHECK})
    ctx.on_cleanup(lambda: _absent_ok(lambda: logs.delete_log_group(logGroupName=group)))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["logGroupArn"]

    key_arn = kms.create_key(
        Description=f"customer managed key for {CHECK}", Policy=_policy_for(ctx.account),
        Tags=[{"TagKey": "scenario", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _absent_ok(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)))

    kms.disable_key(KeyId=key_arn)
    _wait_key(kms, key_arn, "Disabled")

    name = _rec_name(ctx)
    end = dt.datetime.now(dt.timezone.utc)
    request = {
        "name": name,
        "type": "SYSTEM_PROMPT_RECOMMENDATION",
        "kmsKeyArn": key_arn,
        "recommendationConfig": {"systemPromptRecommendationConfig": {
            "systemPrompt": {"text": "Answer billing questions briefly and politely."},
            "agentTraces": {"cloudwatchLogs": {
                "logGroupArns": [group_arn], "serviceNames": ["agent-rec-kms-off"],
                "startTime": end - dt.timedelta(days=1), "endTime": end}},
            "evaluationConfig": {"evaluators": [
                {"evaluatorArn": "arn:aws:bedrock-agentcore:::evaluator/Builtin.Helpfulness"}]},
        }},
        "tags": {"scenario": CHECK},
    }

    def _start_while_disabled():
        made = agentcore.start_recommendation(**request)
        ctx.on_cleanup(lambda rid=made["recommendationId"]: _drop_recommendation(agentcore, rid))
        return made

    got = _refused(_start_while_disabled)
    want = (
        "ValidationException",
        f"The KMS key '{key_arn}' is not enabled (current state: Disabled). "
        "Provide an enabled KMS key.",
    )
    assert got == want, f"a disabled key gave {got!r}, expected {want!r}"
    assert name not in _listed_names(agentcore), (
        f"the refused request still listed a recommendation named {name!r}"
    )

    kms.enable_key(KeyId=key_arn)
    _wait_key(kms, key_arn, "Enabled")

    made = None
    for attempt in range(8):
        try:
            made = agentcore.start_recommendation(**request)
            break
        except ClientError as exc:
            # A re-enabled key can take a few seconds to be usable by the service.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    rec_id = made["recommendationId"]
    ctx.on_cleanup(lambda: _drop_recommendation(agentcore, rec_id))

    read = agentcore.get_recommendation(recommendationId=rec_id)
    assert read["name"] == name, f"recommendation name read back {read['name']!r}"
    assert read.get("kmsKeyArn") == key_arn, (
        f"the recommendation reports key {read.get('kmsKeyArn')!r}, expected the enabled key"
    )
    deadline = time.monotonic() + 60
    while name not in _listed_names(agentcore):
        if time.monotonic() > deadline:
            raise AssertionError(f"the started recommendation {name!r} never listed")
        time.sleep(2)
    _drop_recommendation(agentcore, rec_id)


def _absent_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
