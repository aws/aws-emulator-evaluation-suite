"""eb-create-version-from-a-bundle-the-bucket-policy-hides-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eb-create-version-from-a-bundle-the-bucket-policy-hides-rejected"
GROUP = "application-versions"
SERVICES = ["elasticbeanstalk", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the given not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package(line: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("public/hello.txt", line)
    return buf.getvalue()


def _clear_bucket(s3, bucket: str) -> None:
    """Drop the bucket policy, every object, then the bucket."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _end_app(eb, app: str) -> None:
    """Delete the application and wait until it no longer lists."""
    eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    deadline = time.monotonic() + 90
    while eb.describe_applications(ApplicationNames=[app])["Applications"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"application {app!r} still lists 90 s after its delete")
        time.sleep(2)


def _refusal_of(fn) -> tuple[int, str, str]:
    """(status, code, message) of the error ``fn`` raises; an unexpected success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the version was expected to be refused but was created: {answer!r}")


def _all_labels(eb, app: str) -> set[str]:
    pages = eb.get_paginator("describe_application_versions").paginate(ApplicationName=app)
    return {v["VersionLabel"] for page in pages for v in page["ApplicationVersions"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApplicationVersion reads its S3 bundle as the caller: a bucket policy denying GetObject
    on it refuses the version, and lifting the deny lets the identical request create it.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_CreateApplicationVersion.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-ebhide-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    visible_key, hidden_key = "visible/pkg.zip", "hidden/pkg.zip"
    s3.put_object(Bucket=bucket, Key=visible_key, Body=_package("visible"))
    s3.put_object(Bucket=bucket, Key=hidden_key, Body=_package("hidden"))

    partition = s3.meta.partition
    deny = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "HideOneBundle",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{hidden_key}",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(deny))

    app = ctx.unique_name("sim2real-xsvc-ebhide-app-")
    eb.create_application(ApplicationName=app, Description="unreadable bundle",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _end_app(eb, app))

    def create(label: str, key: str):
        return eb.create_application_version(
            ApplicationName=app, VersionLabel=label,
            SourceBundle={"S3Bucket": bucket, "S3Key": key}, Process=False,
        )

    # Positive control: the bundle the policy leaves readable makes a version.
    made = create("visible", visible_key)["ApplicationVersion"]
    assert made["VersionLabel"] == "visible", f"control version came back as {made!r}"

    got = _refusal_of(lambda: create("hidden", hidden_key))
    expected = (
        400, "InvalidParameterCombination",
        f"Unable to download from S3 location (Bucket: {bucket}  Key: {hidden_key}). "
        f"Reason: Forbidden: S3Bucket={bucket}, S3Key={hidden_key}",
    )
    assert got == expected, f"refusal was {got!r}, expected {expected!r}"

    labels = _all_labels(eb, app)
    assert labels == {"visible"}, f"after the refusal the application lists {sorted(labels)!r}"

    # Lift the deny; it can take a moment to stop applying, so the identical request is retried a
    # bounded number of times with backoff while it is still refused the same way.
    s3.delete_bucket_policy(Bucket=bucket)
    for attempt in range(6):
        try:
            create("hidden", hidden_key)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != got[1] or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 16))
    read = eb.describe_application_versions(ApplicationName=app, VersionLabels=["hidden"])
    bundles = [v["SourceBundle"] for v in read["ApplicationVersions"]]
    assert bundles == [{"S3Bucket": bucket, "S3Key": hidden_key}], (
        f"with the deny lifted the version reads back as {bundles!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
