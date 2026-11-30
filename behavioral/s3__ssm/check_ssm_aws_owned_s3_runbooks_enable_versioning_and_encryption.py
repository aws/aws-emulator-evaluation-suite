"""ssm-aws-owned-s3-runbooks-enable-versioning-and-encryption."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ssm-aws-owned-s3-runbooks-enable-versioning-and-encryption"
GROUP = "automation"
SERVICES = ['s3', 'ssm']

_DONE = ("Success", "Failed", "TimedOut", "Cancelled")


def _finished(ssm, execution_id, timeout_s=120):
    deadline = time.monotonic() + timeout_s
    while True:
        ex = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if ex["AutomationExecutionStatus"] in _DONE:
            return ex
        if time.monotonic() >= deadline:
            raise AssertionError(f"automation {execution_id} still {ex['AutomationExecutionStatus']!r}")
        time.sleep(2)


def _delete_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """The AWS-owned runbooks AWS-ConfigureS3BucketVersioning and AWS-EnableS3BucketEncryption
    succeed and leave the bucket versioned and encrypted with the requested algorithm.

    Reference: https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-configures3bucketversioning.html
    """
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3rb-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))

    ex = _finished(ssm, ssm.start_automation_execution(
        DocumentName="AWS-ConfigureS3BucketVersioning",
        Parameters={"BucketName": [bucket], "VersioningState": ["Enabled"]})["AutomationExecutionId"])
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"AWS-ConfigureS3BucketVersioning ended {ex['AutomationExecutionStatus']!r}: {ex.get('FailureMessage')!r}"
    )
    status = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert status == "Enabled", f"versioning reads back {status!r}"

    ex = _finished(ssm, ssm.start_automation_execution(
        DocumentName="AWS-EnableS3BucketEncryption",
        Parameters={"BucketName": [bucket], "SSEAlgorithm": ["aws:kms"]})["AutomationExecutionId"])
    assert ex["AutomationExecutionStatus"] == "Success", (
        f"AWS-EnableS3BucketEncryption ended {ex['AutomationExecutionStatus']!r}: {ex.get('FailureMessage')!r}"
    )
    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
    assert algo == "aws:kms", f"default encryption reads back {algo!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
