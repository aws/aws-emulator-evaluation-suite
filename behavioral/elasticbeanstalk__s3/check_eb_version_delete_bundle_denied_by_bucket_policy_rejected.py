"""eb-version-delete-bundle-denied-by-bucket-policy-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eb-version-delete-bundle-denied-by-bucket-policy-rejected"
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


def _zip_with(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app/README.txt", text)
    return buf.getvalue()


def _empty_and_delete(s3, bucket: str) -> None:
    """Lift the bucket policy first (it denies deletes), then remove the objects and the bucket."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_app(eb, app: str) -> None:
    """Delete the application and wait until it is gone, so the bucket it read is deleted after it."""
    eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    deadline = time.monotonic() + 90
    while eb.describe_applications(ApplicationNames=[app])["Applications"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"application {app!r} still lists 90 s after its delete")
        time.sleep(2)


def _refused(fn) -> tuple[int, str, str]:
    """(status, code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the delete was expected to be refused but answered {out!r}")


def _version_labels(eb, app: str) -> set[str]:
    pages = eb.get_paginator("describe_application_versions").paginate(ApplicationName=app)
    return {v["VersionLabel"] for page in pages for v in page["ApplicationVersions"]}


def _status_of(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _register(eb, app: str, label: str, bucket: str, key: str) -> None:
    eb.create_application_version(
        ApplicationName=app, VersionLabel=label,
        SourceBundle={"S3Bucket": bucket, "S3Key": key}, Process=False,
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A DeleteSourceBundle delete whose S3 DeleteObject the bucket policy denies answers 400
    SourceBundleDeletionFailure: the version is gone, the bundle stays, and lifting the deny lets it go.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DeleteApplicationVersion.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    assert caller.startswith("arn:"), f"caller identity has no ARN shape: {caller[:12]!r}"

    bucket = ctx.unique_name("sim2real-xsvc-ebdeny-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    open_key, guarded_key = "open/app.zip", "guarded/app.zip"
    guarded_body = _zip_with(f"guarded bundle of {bucket}")
    s3.put_object(Bucket=bucket, Key=open_key, Body=_zip_with(f"open bundle of {bucket}"))
    s3.put_object(Bucket=bucket, Key=guarded_key, Body=guarded_body)

    # The deny names only this account and only the guarded object.
    partition = s3.meta.partition
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "KeepGuardedBundle",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "s3:DeleteObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/{guarded_key}",
        }],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    stored = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    assert [s["Effect"] for s in stored["Statement"]] == ["Deny"], f"bucket policy reads {stored!r}"

    app = ctx.unique_name("sim2real-xsvc-ebdeny-app-")
    eb.create_application(ApplicationName=app, Description="denied bundle delete",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _remove_app(eb, app))

    # Positive control: a bundle the policy does not cover is deleted with its version.
    _register(eb, app, "open", bucket, open_key)
    eb.delete_application_version(ApplicationName=app, VersionLabel="open", DeleteSourceBundle=True)
    status = _status_of(s3, bucket, open_key)
    assert status == 404, f"the uncovered bundle should be gone, HeadObject answered {status}"

    _register(eb, app, "guarded", bucket, guarded_key)
    got = _refused(lambda: eb.delete_application_version(
        ApplicationName=app, VersionLabel="guarded", DeleteSourceBundle=True))
    # The message quotes S3's own denial of the caller, then S3 request details whose request id
    # differs per call; those details are compared field by field without it.
    head, _, details = got[2].partition(" (Service: Amazon S3; ")
    fields = dict(part.split(": ", 1) for part in details.rstrip(")").split("; ") if ": " in part)
    fields.pop("Request ID", None)
    expected_head = (
        "Application version deleted but unable to delete S3 source bundle: "
        f"User: {caller} is not authorized to perform: s3:DeleteObject on resource: "
        f"\"arn:{partition}:s3:::{bucket}/{guarded_key}\" with an explicit deny in a resource-based "
        f"policy: S3Bucket={bucket}, S3Key={guarded_key}"
    )
    expected = (400, "SourceBundleDeletionFailure", expected_head,
                {"Status Code": "403", "Error Code": "AccessDenied", "Proxy": "null"})
    observed = (got[0], got[1], head, fields)
    assert observed == expected, f"refusal was {observed!r}, expected {expected!r}"

    labels = _version_labels(eb, app)
    assert "guarded" not in labels, f"the version still lists after the refused delete: {sorted(labels)!r}"
    kept = s3.get_object(Bucket=bucket, Key=guarded_key)["Body"].read()
    assert kept == guarded_body, (
        f"the guarded bundle should be intact, read {len(kept)} bytes of {len(guarded_body)}"
    )

    # Lift the deny: the same label registers again and the identical delete removes the bundle.
    s3.delete_bucket_policy(Bucket=bucket)
    # A removed bucket policy can take a moment to stop applying, so a refusal here is retried a
    # bounded number of times with backoff, re-registering the version the refused delete removed.
    for attempt in range(6):
        _register(eb, app, "guarded", bucket, guarded_key)
        try:
            eb.delete_application_version(
                ApplicationName=app, VersionLabel="guarded", DeleteSourceBundle=True)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "SourceBundleDeletionFailure" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 16))
    labels = _version_labels(eb, app)
    assert "guarded" not in labels, f"the restored version still lists: {sorted(labels)!r}"
    status = _status_of(s3, bucket, guarded_key)
    assert status == 404, f"with the deny lifted the bundle should be gone, HeadObject answered {status}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
