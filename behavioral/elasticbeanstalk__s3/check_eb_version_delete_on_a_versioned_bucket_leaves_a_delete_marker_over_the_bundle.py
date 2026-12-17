"""eb-version-delete-on-a-versioned-bucket-leaves-a-delete-marker-over-the-bundle."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eb-version-delete-on-a-versioned-bucket-leaves-a-delete-marker-over-the-bundle"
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


def _archive(note: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Procfile", f"web: echo {note}\n")
    return buf.getvalue()


def _purge_versioned(s3, bucket: str) -> None:
    """Every object version and delete marker goes, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _retire_app(eb, app: str) -> None:
    """Delete the application and wait until it no longer lists."""
    eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    deadline = time.monotonic() + 90
    while eb.describe_applications(ApplicationNames=[app])["Applications"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"application {app!r} still lists 90 s after its delete")
        time.sleep(2)


def _history(s3, bucket: str, key: str) -> tuple[list[dict], list[dict]]:
    """(object versions, delete markers) recorded for exactly ``key``."""
    versions, markers = [], []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=key):
        versions += [v for v in page.get("Versions", []) if v["Key"] == key]
        markers += [m for m in page.get("DeleteMarkers", []) if m["Key"] == key]
    return versions, markers


def _head_code(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a versioned bucket, DeleteSourceBundle true hides the bundle behind a new latest delete
    marker while its object version stays readable by VersionId with its original bytes.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DeleteApplicationVersion.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/DeletingObjectVersions.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-ebver-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _purge_versioned(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    state = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    assert state == "Enabled", f"bucket versioning reads {state!r}"

    key = "releases/site.zip"
    body = _archive(bucket)
    put_version = s3.put_object(Bucket=bucket, Key=key, Body=body).get("VersionId")
    assert put_version and put_version != "null", f"PutObject returned VersionId {put_version!r}"

    app = ctx.unique_name("sim2real-xsvc-ebver-app-")
    eb.create_application(ApplicationName=app, Description="versioned bundle bucket",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _retire_app(eb, app))

    eb.create_application_version(
        ApplicationName=app, VersionLabel="release-1",
        SourceBundle={"S3Bucket": bucket, "S3Key": key}, Process=False,
    )
    eb.delete_application_version(ApplicationName=app, VersionLabel="release-1", DeleteSourceBundle=True)
    remaining = eb.describe_application_versions(ApplicationName=app, VersionLabels=["release-1"])
    assert remaining["ApplicationVersions"] == [], (
        f"the deleted version still reads back: {remaining['ApplicationVersions']!r}"
    )

    status = _head_code(s3, bucket, key)
    assert status == 404, f"the bundle's current version should be hidden, HeadObject answered {status}"

    versions, markers = _history(s3, bucket, key)
    kept = [(v["VersionId"], v["IsLatest"]) for v in versions]
    assert kept == [(put_version, False)], (
        f"the uploaded object version should survive as non-latest, versions are {kept!r}"
    )
    latest_markers = [m for m in markers if m["IsLatest"]]
    assert len(markers) == 1 and len(latest_markers) == 1, (
        f"exactly one delete marker, the latest, should cover the bundle; markers are {markers!r}"
    )

    restored = s3.get_object(Bucket=bucket, Key=key, VersionId=put_version)["Body"].read()
    assert restored == body, f"the kept object version reads {len(restored)} bytes, {len(body)} written"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
