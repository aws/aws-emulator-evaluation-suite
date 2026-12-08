"""delete-application-version-vanished-source-bundle-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-application-version-vanished-source-bundle-rejected'
GROUP = 'application-versions'
SERVICES = ['elasticbeanstalk']

# Smallest valid zip archive: one end-of-central-directory record.
_EMPTY_ZIP = b"PK\x05\x06" + b"\x00" * 18


def _not_found_ok(undo, *codes: str):
    """A cleanup that runs ``undo()`` and treats only the given not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _labels(eb, app: str) -> set[str]:
    pages = eb.get_paginator("describe_application_versions").paginate(ApplicationName=app)
    return {v["VersionLabel"] for page in pages for v in page["ApplicationVersions"]}


def _object_status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _register_version(eb, app: str, label: str, bucket: str, key: str) -> None:
    created = eb.create_application_version(
        ApplicationName=app, VersionLabel=label,
        SourceBundle={"S3Bucket": bucket, "S3Key": key},
    )["ApplicationVersion"]
    arn = created.get("ApplicationVersionArn", "")
    shape = rf"arn:aws[a-z-]*:elasticbeanstalk:[a-z0-9-]+:\d{{12}}:applicationversion/{app}/{label}"
    assert re.fullmatch(shape, arn), f"ApplicationVersionArn {arn!r} does not have the shape {shape!r}"
    assert created["SourceBundle"] == {"S3Bucket": bucket, "S3Key": key}, (
        f"SourceBundle came back as {created['SourceBundle']!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a version with DeleteSourceBundle whose S3 object is gone answers 400
    SourceBundleDeletionFailure, yet the version itself is removed and its label is reusable.
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-ebsb-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_not_found_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    kept, gone = "control/bundle.zip", "vanishing/bundle.zip"
    for key in (kept, gone):
        s3.put_object(Bucket=bucket, Key=key, Body=_EMPTY_ZIP)
        # S3 DeleteObject on an absent key succeeds, so this cleanup is safe after the body removes it.
        ctx.on_cleanup(lambda k=key: s3.delete_object(Bucket=bucket, Key=k))

    app = ctx.unique_name("sim2real-ebsb-app-")
    eb.create_application(ApplicationName=app, Description="source bundle deletion")
    ctx.on_cleanup(lambda: eb.delete_application(ApplicationName=app, TerminateEnvByForce=True))

    # Positive control: a version whose bundle exists is deleted together with that bundle.
    _register_version(eb, app, "control", bucket, kept)
    eb.delete_application_version(ApplicationName=app, VersionLabel="control", DeleteSourceBundle=True)
    assert "control" not in _labels(eb, app), "the control version still lists after its delete"
    status = _object_status(s3, bucket, kept)
    assert status == 404, f"the control bundle should be gone from S3, HeadObject answered {status}"

    # Break one thing: the bundle object is removed after the version was registered.
    _register_version(eb, app, "orphan", bucket, gone)
    s3.delete_object(Bucket=bucket, Key=gone)
    got_status, code, message = _refusal(
        lambda: eb.delete_application_version(
            ApplicationName=app, VersionLabel="orphan", DeleteSourceBundle=True
        )
    )
    # The message states the deletion and the S3 reason; a trailing parenthetical of S3 request
    # details varies per call and is not part of the template, so it is dropped before comparing.
    template = re.sub(r"\s*\([^()]*\)\s*$", "", message)
    expected = "Application version deleted but unable to delete S3 source bundle: Not Found"
    assert (got_status, code, template) == (400, "SourceBundleDeletionFailure", expected), (
        f"refusal was {(got_status, code, template)!r}, "
        f"expected {(400, 'SourceBundleDeletionFailure', expected)!r}"
    )

    # The refusal reports only the bundle: the version record is already gone.
    remaining = _labels(eb, app)
    assert "orphan" not in remaining, f"the version still lists after the refused delete: {sorted(remaining)!r}"
    by_label = eb.describe_application_versions(ApplicationName=app, VersionLabels=["orphan"])
    assert by_label["ApplicationVersions"] == [], (
        f"a read by label still returns {by_label['ApplicationVersions']!r}"
    )

    # Restore the bundle: the same label registers again and the identical delete now succeeds.
    s3.put_object(Bucket=bucket, Key=gone, Body=_EMPTY_ZIP)
    _register_version(eb, app, "orphan", bucket, gone)
    eb.delete_application_version(ApplicationName=app, VersionLabel="orphan", DeleteSourceBundle=True)
    assert "orphan" not in _labels(eb, app), "the restored version still lists after its delete"
    status = _object_status(s3, bucket, gone)
    assert status == 404, f"the restored bundle should be gone from S3, HeadObject answered {status}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
