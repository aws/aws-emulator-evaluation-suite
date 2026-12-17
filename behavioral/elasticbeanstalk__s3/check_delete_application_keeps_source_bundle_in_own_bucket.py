"""delete-application-keeps-source-bundle-in-own-bucket."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-application-keeps-source-bundle-in-own-bucket"
GROUP = "storage-bucket"
SERVICES = ["elasticbeanstalk", "s3"]


def _bundle(marker: str) -> bytes:
    """A small zip source bundle whose only file carries ``marker``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.html", f"<html><body>{marker}</body></html>\n")
    return buf.getvalue()


def _app_present(eb, name: str) -> bool:
    return bool(eb.describe_applications(ApplicationNames=[name])["Applications"])


def _drop_app(eb, name: str) -> None:
    """Delete the application when a read still shows it."""
    if _app_present(eb, name):
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _until(probe, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteApplication removes the application and its versions from Elastic Beanstalk but
    leaves a version's source bundle in the customer's own bucket intact and readable.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DeleteApplication.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-ebsrc-").lower()
    app = ctx.unique_name("sim2real-xsvc-ebapp-")
    label = "v1"
    key = f"bundles/{app}.zip"
    body = _bundle(app)

    # us-east-1 is S3's default Region and refuses an explicit LocationConstraint.
    cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=body)

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=app: _drop_app(eb, n))
    version = eb.create_application_version(
        ApplicationName=app, VersionLabel=label, Process=False,
        SourceBundle={"S3Bucket": bucket, "S3Key": key},
    )["ApplicationVersion"]
    assert version["SourceBundle"] == {"S3Bucket": bucket, "S3Key": key}, (
        f"the version recorded SourceBundle {version['SourceBundle']!r}"
    )
    listed = eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"]
    assert [v["VersionLabel"] for v in listed] == [label], (
        f"before the delete the application lists versions {[v['VersionLabel'] for v in listed]!r}"
    )

    eb.delete_application(ApplicationName=app)
    _until(lambda: _app_present(eb, app), lambda present: not present,
           budget_s=120, what="the application disappearing from DescribeApplications")
    left = eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"]
    assert left == [], f"after the delete {len(left)} version(s) of the application still list"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(body), (
        f"the source bundle now has ContentLength {head['ContentLength']!r}, expected {len(body)}"
    )
    got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert got == body, f"the source bundle reads back {len(got)} bytes that differ from the upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
