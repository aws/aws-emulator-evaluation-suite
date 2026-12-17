"""batch-evaluation-data-keys-generated-under-own-key-with-job-context."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-data-keys-generated-under-own-key-with-job-context"
GROUP = "kms-encryption"
SERVICES = ["bedrock-agentcore", "kms"]

_CONTEXT_KEY = "aws:bedrock-agentcore:batchEvaluationArn"
_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")


def _safe_name(ctx) -> str:
    """Unique job name limited to letters, digits and underscores."""
    return "".join(c if c.isalnum() else "_" for c in ctx.unique_name("agentcorekmsout"))[:48]


def _policy(account: str, region: str) -> str:
    jobs = f"arn:aws:bedrock-agentcore:{region}:{account}:batch-evaluate/*"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "EvaluationService", "Effect": "Allow",
             "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account},
                           "ArnLike": {"aws:SourceArn": jobs},
                           "StringLike": {f"kms:EncryptionContext:{_CONTEXT_KEY}": jobs}}},
        ],
    })


def _key_events(trail, key_arn: str) -> list:
    """Every CloudTrail management event recorded against ``key_arn``, parsed."""
    found, token = [], None
    while True:
        kwargs = {"LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
                  "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = trail.lookup_events(**kwargs)
        found.extend(json.loads(e["CloudTrailEvent"]) for e in page.get("Events", []))
        token = page.get("NextToken")
        if not token:
            return found


def _data_keys_for(events: list, job_arn: str) -> list:
    return [
        e for e in events
        if e.get("eventName") == "GenerateDataKey"
        and ((e.get("requestParameters") or {}).get("encryptionContext") or {}).get(_CONTEXT_KEY)
        == job_arn
    ]


def _retire(agentcore, job_id: str) -> None:
    """Stop a running job, wait for its terminal state, delete it and wait until it is gone."""
    try:
        status = agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _FINISHED:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    limit = time.monotonic() + 120
    while agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"] not in _FINISHED:
        if time.monotonic() > limit:
            raise AssertionError("batch evaluation never finished")
        time.sleep(2)
    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    while True:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit + 60:
            raise AssertionError("deleted batch evaluation still reads")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch evaluation started with a customer managed key reports that key, and KMS records
    data keys generated under it with the job's own ARN as encryption context.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-encryption.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    trail = ctx.client("cloudtrail")

    group = ctx.unique_name("/agentcore-kms/kms-out")
    logs.create_log_group(logGroupName=group, tags={"scenario": CHECK})
    ctx.on_cleanup(lambda: _missing_ok(lambda: logs.delete_log_group(logGroupName=group)))

    key_arn = kms.create_key(
        Description=f"customer managed key for {CHECK}", Policy=_policy(ctx.account, ctx.region),
        Tags=[{"TagKey": "scenario", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _missing_ok(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)))

    name = _safe_name(ctx)
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=name,
        kmsKeyArn=key_arn,
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={"cloudWatchLogs": {
            "serviceNames": ["agent-kms-out"], "logGroupNames": [group]}},
        tags={"scenario": CHECK},
    )
    job_id, job_arn = started["batchEvaluationId"], started["batchEvaluationArn"]
    ctx.on_cleanup(lambda: _retire(agentcore, job_id))
    assert started.get("kmsKeyArn") == key_arn, (
        f"StartBatchEvaluation echoed key {started.get('kmsKeyArn')!r}, expected the check's key"
    )

    limit = time.monotonic() + 300
    while (job := agentcore.get_batch_evaluation(batchEvaluationId=job_id))["status"] not in _FINISHED:
        if time.monotonic() > limit:
            raise AssertionError(f"batch evaluation still {job['status']!r} after 300 s")
        time.sleep(2)
    assert job["status"] in ("COMPLETED", "COMPLETED_WITH_ERRORS"), (
        f"batch evaluation finished {job['status']!r}, expected COMPLETED or COMPLETED_WITH_ERRORS"
    )
    assert job.get("kmsKeyArn") == key_arn, (
        f"GetBatchEvaluation reports key {job.get('kmsKeyArn')!r}, expected the check's key"
    )

    # CloudTrail event history publishes KMS calls minutes after they are made.
    limit = time.monotonic() + min(1200.0, max(60.0, ctx.time_left() - 120.0))
    events = _key_events(trail, key_arn)
    pause = 2.0
    while not _data_keys_for(events, job_arn):
        if time.monotonic() > limit:
            summary = sorted({(e.get("eventName"), json.dumps(
                (e.get("requestParameters") or {}).get("encryptionContext"), sort_keys=True))
                for e in events})
            raise AssertionError(
                f"no GenerateDataKey under the key carried the job ARN as context; saw {summary!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        events = _key_events(trail, key_arn)

    generated = _data_keys_for(events, job_arn)
    for event in generated:
        used = [r.get("ARN") for r in event.get("resources", [])]
        assert key_arn in used, f"GenerateDataKey was recorded against {len(used)} other key(s)"
        assert event.get("errorCode") is None, (
            f"GenerateDataKey for the job failed with {event.get('errorCode')!r}"
        )

    _retire(agentcore, job_id)


def _missing_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException"):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
