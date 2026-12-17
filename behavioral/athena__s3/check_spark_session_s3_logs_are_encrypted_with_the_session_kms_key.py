"""spark-session-s3-logs-are-encrypted-with-the-session-kms-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spark-session-s3-logs-are-encrypted-with-the-session-kms-key"
GROUP = "spark-logging"
SERVICES = ["athena", "s3"]

_ENGINE = "Apache Spark version 3.5"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(s3, bucket: str, prefix: str) -> list[str]:
    pages = s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
    return sorted(o["Key"] for page in pages for o in page.get("Contents", []))


def _empty_and_delete(s3, bucket: str) -> None:
    """Empty and delete the bucket, emptying again when a late log object lands meanwhile."""
    for attempt in range(6):
        for key in _keys(s3, bucket, ""):
            s3.delete_object(Bucket=bucket, Key=key)
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _session_state(athena, session_id: str, wanted: set[str], budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
        if state in wanted or state in ("TERMINATED", "FAILED"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"session still {state!r} after {budget_s:.0f}s")
        time.sleep(2)


def _end_session(athena, session_id: str) -> None:
    """Terminate the session unless it has already ended, then wait for it to be TERMINATED."""
    state = athena.get_session_status(SessionId=session_id)["Status"]["State"]
    if state not in ("TERMINATING", "TERMINATED", "FAILED"):
        athena.terminate_session(SessionId=session_id)
    _session_state(athena, session_id, {"TERMINATED"}, 300.0)


def _create_workgroup(athena, name: str, role_arn: str) -> None:
    """Create the Spark workgroup, retrying while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            athena.create_work_group(
                Name=name,
                Configuration={"EngineVersion": {"SelectedEngineVersion": _ENGINE},
                               "ExecutionRole": role_arn,
                               "EnforceWorkGroupConfiguration": False},
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _once_role_assumable(start):
    """Run ``start()``, retrying while Athena cannot yet assume the just-created execution role."""
    for attempt in range(8):
        try:
            return start()
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = (err["Code"] == "InvalidRequestException"
                           and err.get("Message", "").startswith("Misconfigured service role"))
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A Spark session started with S3 logging and a KMS key delivers its logs to the given S3
    location, and every delivered log object is SSE-KMS encrypted with exactly that key.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-logging-monitoring.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    bucket = ctx.unique_name("sim2real-xsvc-sparklog-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-xsvc-spark-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "athena.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="spark-log-delivery", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*",
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                        "kms:DescribeKey"],
             "Resource": key_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="spark-log-delivery"),
        "NoSuchEntity"))

    workgroup = ctx.unique_name("sim2real-xsvc-spark-")
    _create_workgroup(athena, workgroup, role_arn)
    ctx.on_cleanup(
        lambda w=workgroup: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True))

    log_prefix = "spark-logs/"
    session_id = _once_role_assumable(lambda: athena.start_session(
        WorkGroup=workgroup,
        EngineConfiguration={},
        MonitoringConfiguration={
            "ManagedLoggingConfiguration": {"Enabled": False},
            "S3LoggingConfiguration": {"Enabled": True, "KmsKey": key_arn,
                                       "LogLocation": f"s3://{bucket}/{log_prefix}"},
        },
        SessionIdleTimeoutInMinutes=5,
    ))["SessionId"]
    ctx.on_cleanup(lambda s=session_id: _end_session(athena, s))

    left = ctx.time_left()
    left = 900.0 if left is None else left
    state = _session_state(athena, session_id, {"IDLE"}, min(600.0, left - 400))
    assert state == "IDLE", f"the session reached {state!r} instead of IDLE"
    described = athena.get_session(SessionId=session_id)["MonitoringConfiguration"]
    assert described["S3LoggingConfiguration"]["KmsKey"] == key_arn, (
        f"GetSession reports S3 logging {described['S3LoggingConfiguration']!r}"
    )

    _end_session(athena, session_id)

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(300.0, left - 120)
    while True:
        delivered = _keys(s3, bucket, log_prefix)
        if delivered:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"no log object reached s3://{bucket}/{log_prefix}")
        time.sleep(2)
    assert _keys(s3, bucket, "") == delivered, (
        f"objects outside the log location: {sorted(set(_keys(s3, bucket, '')) - set(delivered))!r}"
    )
    encryption = {}
    for key in delivered:
        head = s3.head_object(Bucket=bucket, Key=key)
        encryption[key] = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
    wrong = {k: v for k, v in encryption.items() if v != ("aws:kms", key_arn)}
    assert not wrong, f"{len(wrong)} of {len(encryption)} log objects are not under the key: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
