"""create-application-version-bundle-denied-by-bucket-policy-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-version-bundle-denied-by-bucket-policy-rejected"
GROUP = "storage-bucket"
SERVICES = ["elasticbeanstalk", "s3"]


def _zip(text: str) -> bytes:
    """A one-file zip source bundle holding ``text``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.txt", text)
    return buf.getvalue()


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_policy(Bucket=bucket)
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_app(eb, name: str) -> None:
    """Delete the application when a read still shows it."""
    if eb.describe_applications(ApplicationNames=[name])["Applications"]:
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)


def _labels(eb, app: str) -> list:
    return sorted(v["VersionLabel"]
                  for v in eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A bucket policy denying s3:GetObject on a source bundle makes CreateApplicationVersion
    refuse that bundle; the allowed neighbour is accepted, and the same call succeeds once lifted.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_CreateApplicationVersion.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-ebpol-").lower()
    app = ctx.unique_name("sim2real-xsvc-ebapp-")
    open_key, denied_key = "open/app.zip", "denied/app.zip"

    # us-east-1 is S3's default Region and refuses an explicit LocationConstraint.
    cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(lambda b=bucket: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=open_key, Body=_zip("open"))
    s3.put_object(Bucket=bucket, Key=denied_key, Body=_zip("denied"))

    partition = s3.meta.partition
    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyBundleRead",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/denied/*",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=app: _remove_app(eb, n))

    eb.create_application_version(
        ApplicationName=app, VersionLabel="open", Process=False,
        SourceBundle={"S3Bucket": bucket, "S3Key": open_key},
    )

    def _denied_version():
        return eb.create_application_version(
            ApplicationName=app, VersionLabel="denied", Process=False,
            SourceBundle={"S3Bucket": bucket, "S3Key": denied_key},
        )

    got = _refusal(_denied_version)
    expected = (
        "InvalidParameterCombination",
        f"Unable to download from S3 location (Bucket: {bucket}  Key: {denied_key}). "
        f"Reason: Forbidden: S3Bucket={bucket}, S3Key={denied_key}",
    )
    assert got == expected, f"a version from the denied bundle answered {got!r}, expected {expected!r}"
    assert _labels(eb, app) == ["open"], (
        f"after the refusal the application lists versions {_labels(eb, app)!r}, expected ['open']"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    # The policy removal propagates; retry the identical call a bounded number of times.
    for attempt in range(8):
        try:
            _denied_version()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterCombination" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    labels = _labels(eb, app)
    assert labels == ["denied", "open"], (
        f"after lifting the deny the application lists versions {labels!r}, expected both"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
