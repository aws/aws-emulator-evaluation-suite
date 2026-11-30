"""sse-c-object-scan-result-skipped-with-status-reasons-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sse-c-object-scan-result-skipped-with-status-reasons-list"
GROUP = "eventing"
SERVICES = ["events", "guardduty"]

_MANAGED_PREFIX = "DO-NOT-DELETE-AmazonGuardDutyMalwareProtectionS3"
_PLAN_WAIT_S = 600
_SCAN_WAIT_S = 900
_CUSTOMER_KEY = bytes(range(32))
_TEARDOWN_WAIT_S = 240


def _remaining(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait no longer than ``cap_s`` and the runner's time left, never under ``floor_s``."""
    left = ctx.time_left()
    return max(floor_s, min(cap_s, left - 20.0 if left is not None else cap_s))


def _ignore_missing(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _drop_bucket(ctx, s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _drop_bucket(ctx, s3, name: str) -> None:
    """Empty and delete the bucket; an object written late is retried a bounded number of times."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _scan_role(ctx, iam, bucket: str) -> str:
    """A role the malware protection plan assumes, granted only what the plan needs on ``bucket``."""
    name = ctx.unique_name("sim2real-xsvc-mpr-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "malware-protection-plan.guardduty.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{_MANAGED_PREFIX}*"
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["events:PutRule", "events:DeleteRule", "events:PutTargets",
                           "events:RemoveTargets"],
                "Resource": [managed],
                "Condition": {"StringLike": {
                    "events:ManagedBy": "malware-protection-plan.guardduty.amazonaws.com"}},
            },
            {"Effect": "Allow", "Action": ["events:DescribeRule", "events:ListTargetsByRule"],
             "Resource": [managed]},
            {"Effect": "Allow",
             "Action": ["s3:PutObjectTagging", "s3:GetObjectTagging",
                        "s3:PutObjectVersionTagging", "s3:GetObjectVersionTagging",
                        "s3:GetObject", "s3:GetObjectVersion"],
             "Resource": [f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["s3:PutBucketNotification", "s3:GetBucketNotification", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}"]},
            {"Effect": "Allow", "Action": ["s3:PutObject"],
             "Resource": [f"arn:aws:s3:::{bucket}/malware-protection-resource-validation-object"]},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="plan-access", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="plan-access"), "NoSuchEntity"))
    return arn


def _queue_for_rule(ctx, sqs, events, pattern: dict) -> str:
    """A queue fed by a new default-bus rule matching ``pattern``; returns the queue URL."""
    qname = ctx.unique_name("sim2real-xsvc-mpq-")[:80]
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_ignore_missing(lambda: sqs.delete_queue(QueueUrl=url),
                                   "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    rname = ctx.unique_name("sim2real-xsvc-mpr-")[:64]
    rarn = events.put_rule(
        Name=rname, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_ignore_missing(lambda: events.delete_rule(Name=rname),
                                   "ResourceNotFoundException"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": qarn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rarn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    added = events.put_targets(Rule=rname, Targets=[{"Id": "plan-events", "Arn": qarn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added!r}"
    ctx.on_cleanup(_ignore_missing(
        lambda: events.remove_targets(Rule=rname, Ids=["plan-events"]),
        "ResourceNotFoundException"))
    return url


def _managed_rules_naming(events, bucket: str) -> list[str]:
    names = []
    for page in events.get_paginator("list_rules").paginate(NamePrefix=_MANAGED_PREFIX):
        names += [r["Name"] for r in page["Rules"] if bucket in r.get("EventPattern", "")]
    return names


def _delete_plan(ctx, gd, events, plan_id: str, bucket: str) -> None:
    """Delete the plan, then wait until it and the managed rule it made for ``bucket`` are gone."""
    try:
        gd.delete_malware_protection_plan(MalwareProtectionPlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _remaining(ctx, _TEARDOWN_WAIT_S, floor_s=20.0)
    while True:
        try:
            gd.get_malware_protection_plan(MalwareProtectionPlanId=plan_id)
            present = True
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            present = False
        if not present and not _managed_rules_naming(events, bucket):
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"plan still present={present} or its managed rule still listed after delete")
        time.sleep(2)


def _create_plan(ctx, gd, role_arn: str, bucket: str) -> str:
    """CreateMalwareProtectionPlan, retried while the new role's grants propagate."""
    deadline = time.monotonic() + _remaining(ctx, 120.0)
    for attempt in range(10):
        try:
            return gd.create_malware_protection_plan(
                Role=role_arn, ProtectedResource={"S3Bucket": {"BucketName": bucket}},
                Tags={"sim2real": CHECK},
            )["MalwareProtectionPlanId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "BadRequestException") or (
                attempt == 9 or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateMalwareProtectionPlan never accepted the role")


def _plan_settled(ctx, gd, plan_id: str) -> dict:
    deadline = time.monotonic() + _remaining(ctx, _PLAN_WAIT_S)
    while True:
        plan = gd.get_malware_protection_plan(MalwareProtectionPlanId=plan_id)
        if plan["Status"] in ("ACTIVE", "WARNING", "ERROR"):
            return plan
        if time.monotonic() > deadline:
            raise AssertionError(f"plan still {plan['Status']!r} when the wait ran out")
        time.sleep(2)


def _allow_customer_keys(s3, bucket: str) -> None:
    """Unblock SSE-C uploads, which new buckets refuse by default."""
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
        "BlockedEncryptionTypes": {"EncryptionType": ["NONE"]},
    }]})


def _put_sealed(ctx, s3, bucket: str, key: str) -> None:
    """An SSE-C upload, retried while the bucket's unblocked setting takes effect."""
    deadline = time.monotonic() + _remaining(ctx, 60.0)
    for attempt in range(10):
        try:
            s3.put_object(Bucket=bucket, Key=key, Body=b"sealed object body\n",
                          SSECustomerAlgorithm="AES256", SSECustomerKey=_CUSTOMER_KEY)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or (
                attempt == 9 or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2 ** attempt, 8))


def _scan_results(ctx, sqs, url: str, keys: set) -> dict:
    """Scan-result events by object key, read until every key in ``keys`` has one."""
    found: dict = {}
    deadline = time.monotonic() + _remaining(ctx, _SCAN_WAIT_S)
    while not keys <= set(found):
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10
        ).get("Messages", []):
            event = json.loads(msg["Body"])
            key = ((event.get("detail") or {}).get("s3ObjectDetails") or {}).get("objectKey")
            found.setdefault(key, event)
        if not keys <= set(found) and time.monotonic() > deadline:
            raise AssertionError(f"scan results arrived for {sorted(found)!r}, not {sorted(keys)!r}")
    return found


def _await_scanning(ctx, s3, sqs, url: str, bucket: str) -> None:
    """Upload probe objects until one's scan result arrives, so the plan is scanning new uploads."""
    for n in range(10):
        key = f"ready/{n}.txt"
        s3.put_object(Bucket=bucket, Key=key, Body=f"readiness probe {n}\n".encode())
        until = time.monotonic() + min(45.0, _remaining(ctx, 45.0, floor_s=10.0))
        while time.monotonic() < until:
            for msg in sqs.receive_message(
                QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10
            ).get("Messages", []):
                event = json.loads(msg["Body"])
                got = ((event.get("detail") or {}).get("s3ObjectDetails") or {}).get("objectKey")
                if got and got.startswith("ready/"):
                    sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
                    return
    raise AssertionError("no scan result arrived for any of 10 probe objects")


@tags("axis:happy-path", "cap:c4", "concern:eventing", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """An SSE-C object's scan-result event reports SKIPPED with statusReasons as a list of strings
    naming why, while a plain object's result reports COMPLETED with statusReasons null.

    Reference: https://docs.aws.amazon.com/guardduty/latest/ug/monitor-with-eventbridge-s3-malware-protection.html
    Reference: https://docs.aws.amazon.com/guardduty/latest/ug/monitoring-malware-protection-s3-scans-gdu.html
    """
    s3, iam, sqs = ctx.client("s3"), ctx.client("iam"), ctx.client("sqs")
    events, gd = ctx.client("events"), ctx.client("guardduty")

    bucket = ctx.unique_name("sim2real-xsvc-mpb-")[:63].lower()
    _make_bucket(ctx, s3, bucket)
    _allow_customer_keys(s3, bucket)
    role_arn = _scan_role(ctx, iam, bucket)
    url = _queue_for_rule(ctx, sqs, events, {
        "source": ["aws.guardduty"],
        "detail-type": ["GuardDuty Malware Protection Object Scan Result"],
        "detail": {"s3ObjectDetails": {"bucketName": [bucket]}},
    })

    plan_id = _create_plan(ctx, gd, role_arn, bucket)
    ctx.on_cleanup(lambda: _delete_plan(ctx, gd, events, plan_id, bucket))
    plan = _plan_settled(ctx, gd, plan_id)
    assert plan["Status"] == "ACTIVE", (
        f"plan settled at {plan['Status']!r} with reasons {plan.get('StatusReasons')!r}")

    _await_scanning(ctx, s3, sqs, url, bucket)
    s3.put_object(Bucket=bucket, Key="objects/plain.txt", Body=b"plain object body\n")
    _put_sealed(ctx, s3, bucket, "objects/sealed.bin")
    found = _scan_results(ctx, sqs, url, {"objects/plain.txt", "objects/sealed.bin"})

    sealed = found["objects/sealed.bin"]["detail"]
    assert sealed.get("scanStatus") == "SKIPPED", (
        f"the SSE-C object's scanStatus was {sealed.get('scanStatus')!r}, expected 'SKIPPED'")
    reasons = (sealed.get("scanResultDetails") or {}).get("statusReasons")
    assert isinstance(reasons, list) and reasons and all(isinstance(r, str) for r in reasons), (
        f"statusReasons of the skipped scan was {reasons!r}, expected a non-empty list of strings")
    # The guide's ACCESS_DENIED (Skipped) sample result is this SSE-C case: scanResultStatus
    # ACCESS_DENIED with statusReasons ["SSE_C_ENCRYPTED_OBJECT"].
    assert reasons == ["SSE_C_ENCRYPTED_OBJECT"], (
        f"statusReasons was {reasons!r}, expected ['SSE_C_ENCRYPTED_OBJECT']")
    result_status = sealed["scanResultDetails"].get("scanResultStatus")
    assert result_status == "ACCESS_DENIED", (
        f"scanResultStatus was {result_status!r}, expected the documented 'ACCESS_DENIED'")

    # The guide's NO_THREATS_FOUND sample: a COMPLETED scan with threats and statusReasons null.
    plain = found["objects/plain.txt"]["detail"]
    assert plain.get("scanStatus") == "COMPLETED", (
        f"the plain object's scanStatus was {plain.get('scanStatus')!r}, expected 'COMPLETED'")
    assert plain.get("scanResultDetails") == {
        "scanResultStatus": "NO_THREATS_FOUND", "threats": None, "statusReasons": None}, (
        f"the plain object's scanResultDetails was {plain.get('scanResultDetails')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
