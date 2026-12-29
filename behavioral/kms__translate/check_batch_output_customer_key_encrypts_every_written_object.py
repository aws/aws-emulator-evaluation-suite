"""batch-output-customer-key-encrypts-every-written-object."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-output-customer-key-encrypts-every-written-object"
GROUP = "encryption"
SERVICES = ["kms", "translate"]

_JOB_BUDGET_S = 1500.0
_SOURCE = "Good morning. The library opens at nine."
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERROR", "FAILED", "STOPPED"}
_SPANISH_MARKERS = ("buenos", "buenas", "biblioteca", "nueve")
_ENGLISH_WORDS = ("morning", "library", "opens")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _stop_and_wait(translate, job_id: str) -> None:
    """Stops a job that is still running and waits until it is terminal, so its bucket outlives it."""
    deadline = time.monotonic() + 600
    status = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]["JobStatus"]
    if status in ("SUBMITTED", "IN_PROGRESS"):
        translate.stop_text_translation_job(JobId=job_id)
    delay = 2.0
    while status not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {status!r} after its stop window")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
        status = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]["JobStatus"]


def _retry_code(code: str, fn, attempts: int = 10):
    """Retries ``fn`` on the one refusal a newly created role answers with until it propagates."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError("unreachable")


def _wait_terminal(ctx, translate, job_id: str) -> dict:
    left = ctx.time_left()
    cap = _JOB_BUDGET_S if left is None else max(5.0, min(_JOB_BUDGET_S, left - 240))
    deadline = time.monotonic() + cap
    delay = 2.0
    while True:
        props = translate.describe_text_translation_job(JobId=job_id)["TextTranslationJobProperties"]
        if props["JobStatus"] in _TERMINAL:
            return props
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {props['JobStatus']!r} after {cap:.0f}s")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch job given a customer managed key, whose key policy grants the data access role only
    Decrypt, GenerateDataKey, CreateGrant, RetireGrant and DescribeKey, writes every output object
    SSE-KMS under that exact key, and the translated text reads back through it.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    translate = ctx.client("translate")

    role_name = ctx.unique_name("sim2real-xsvc-trl-cmk-")[:64]
    bucket = ctx.unique_name("sim2real-xsvc-trl-cmk-").lower()[:63]

    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "translate.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned an ARN not naming the role sent: {role_arn!r}"
    )
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/translated/*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="bucket-access"), "NoSuchEntity")
    )

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "TranslateDataAccessRole",
                "Effect": "Allow",
                "Principal": {"AWS": role_arn},
                "Action": [
                    "kms:Decrypt",
                    "kms:GenerateDataKey",
                    "kms:CreateGrant",
                    "kms:RetireGrant",
                    "kms:DescribeKey",
                ],
                "Resource": "*",
            },
        ],
    }
    # A key policy naming a role IAM has not yet propagated is refused as malformed.
    key_arn = _retry_code(
        "MalformedPolicyDocumentException",
        lambda: kms.create_key(
            Description="sim2real translate batch output key",
            Policy=json.dumps(key_policy),
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        ),
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _schedule_key_deletion(kms, key_arn))
    assert re.fullmatch(rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]+", key_arn), (
        f"CreateKey returned a key ARN of unexpected shape: {key_arn!r}"
    )

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="source/notice.txt", Body=_SOURCE.encode("utf-8"), ContentType="text/plain")

    def _start():
        return _retry_code(
            "InvalidRequestException",
            lambda: translate.start_text_translation_job(
                JobName=ctx.unique_name("sim2real-xsvc-trl-cmk-")[:256],
                InputDataConfig={"S3Uri": f"s3://{bucket}/source/", "ContentType": "text/plain"},
                OutputDataConfig={
                    "S3Uri": f"s3://{bucket}/translated/",
                    "EncryptionKey": {"Type": "KMS", "Id": key_arn},
                },
                DataAccessRoleArn=role_arn,
                SourceLanguageCode="en",
                TargetLanguageCodes=["es"],
                ClientToken=ctx.unique_name("tok")[:64].replace("_", "-"),
            ),
        )["JobId"]

    # A new role can reach the job runner after the start call accepts it; the job then fails on
    # access alone, and one fresh job is started once the role has had time to propagate.
    for _ in range(2):
        job_id = _start()
        ctx.on_cleanup(lambda j=job_id: _stop_and_wait(translate, j))
        assert re.fullmatch(r"[\w.:/=+\-%@]{1,32}", job_id), f"StartTextTranslationJob returned job id {job_id!r}"
        props = _wait_terminal(ctx, translate, job_id)
        message = props.get("Message") or ""
        if props["JobStatus"] != "FAILED" or not message.startswith(("NO_READ_ACCESS", "NO_WRITE_ACCESS")):
            break
    assert props["JobStatus"] == "COMPLETED", (
        f"job ended {props['JobStatus']!r} with message {props.get('Message')!r}"
    )
    echoed = props["OutputDataConfig"].get("EncryptionKey")
    assert echoed == {"Type": "KMS", "Id": key_arn}, f"job reports output key {echoed!r}"

    keys = [
        o["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix="translated/")
        for o in page.get("Contents", [])
    ]
    translated = [k for k in keys if k.endswith("es.notice.txt")]
    assert len(translated) == 1, f"expected one es.notice.txt under translated/, got keys {keys!r}"

    for key in keys:
        head = s3.head_object(Bucket=bucket, Key=key)
        got = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
        assert got == ("aws:kms", key_arn), f"object {key!r} is encrypted as {got!r}"

    text = s3.get_object(Bucket=bucket, Key=translated[0])["Body"].read().decode("utf-8")
    assert text.strip() and text.strip() != _SOURCE, f"translated object holds {text!r}"
    words = set(re.findall(r"\w+", text.lower()))
    assert words & set(_SPANISH_MARKERS), f"translated object holds no Spanish word of {_SPANISH_MARKERS!r}: {text!r}"
    assert not words & set(_ENGLISH_WORDS), f"translated object still holds English source words: {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
