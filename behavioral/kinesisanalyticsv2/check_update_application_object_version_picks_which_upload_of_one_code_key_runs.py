"""update-application-object-version-picks-which-upload-of-one-code-key-runs."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-application-object-version-picks-which-upload-of-one-code-key-runs'
GROUP = 'code-updates'
SERVICES = ['kinesisanalyticsv2']

_KEY = "pipeline.zip"
_RUNTIME = "FLINK-1_20"
_VERSION_ID = re.compile(r"^[A-Za-z0-9._-]{16,}$")


def _package(marker: str) -> bytes:
    """A PyFlink zip whose single module carries ``marker``, so each upload differs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", f"BUILD = {marker!r}\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` draws; an acceptance raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted: {got.get('ApplicationDetail', got)!r}")


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _drop_application(kda, app: str) -> None:
    """Delete the application and wait until a read no longer finds it."""
    stamp = kda.describe_application(ApplicationName=app)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=app, CreateTimestamp=stamp)
    for _ in range(60):
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {app} still readable two minutes after its delete")


def _code_location(detail: dict) -> dict:
    code = detail["ApplicationConfigurationDescription"]["ApplicationCodeConfigurationDescription"]
    return code["CodeContentDescription"]["S3ApplicationCodeLocationDescription"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Re-uploading code under the same key changes nothing until ObjectVersionUpdate names the new
    upload; a version the key never had is refused, and each application version keeps its own.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/troubleshooting-update.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-kdacode-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=_package("first"))["VersionId"]
    assert first != "null" and _VERSION_ID.match(first), (
        f"an upload to a versioned bucket returned version id {first!r}")

    role = ctx.unique_name("sim2real-kdacode-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    iam.put_role_policy(RoleName=role, PolicyName="read-code", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"{bucket_arn}/{_KEY}"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-code"), "NoSuchEntity"))

    app = ctx.unique_name("sim2real-kdacode-")
    config = {
        "ApplicationCodeConfiguration": {
            "CodeContentType": "ZIPFILE",
            "CodeContent": {"S3ContentLocation": {
                "BucketARN": bucket_arn, "FileKey": _KEY, "ObjectVersion": first}}},
        "EnvironmentProperties": {"PropertyGroups": [{
            "PropertyGroupId": "kinesis.analytics.flink.run.options",
            "PropertyMap": {"python": "main.py"}}]},
    }
    for attempt in range(8):
        try:
            kda.create_application(ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                                   ServiceExecutionRole=role_arn, ApplicationConfiguration=config,
                                   Tags=[{"Key": "sim2real", "Value": CHECK}])
            break
        except ClientError as exc:
            # A new role can take a few seconds before the service may assume it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "role" not in err.get("Message", ""):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** attempt)
    ctx.on_cleanup(_teardown(lambda: _drop_application(kda, app), "ResourceNotFoundException"))

    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=_package("second"))["VersionId"]
    assert second != "null" and _VERSION_ID.match(second), (
        f"a second upload to a versioned bucket returned version id {second!r}")
    assert second != first, "two uploads of one key in a versioned bucket shared a version id"

    held = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    held_loc = _code_location(held)
    assert held_loc.get("ObjectVersion") == first, (
        f"after a second upload the application names version {held_loc.get('ObjectVersion')!r}, "
        "expected it to keep the version it was created with")
    assert held["ApplicationVersionId"] == 1, (
        f"an S3 upload alone moved the application to version {held['ApplicationVersionId']!r}")

    missing = "0" * 32
    got = _refusal(lambda: kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ApplicationCodeConfigurationUpdate": {
            "CodeContentUpdate": {"S3ContentLocationUpdate": {
                "BucketARNUpdate": bucket_arn, "FileKeyUpdate": _KEY,
                "ObjectVersionUpdate": missing}}}}))
    assert got == ("InvalidArgumentException",
                   "Please check the role provided or validity of S3 location you provided. "
                   f"We are unable to get the specified fileKey: {_KEY} in the specified bucket: "
                   f"{bucket} with version id: {missing}"), (
        f"an object version the key never had drew {got!r}")
    after_refusal = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert (after_refusal["ApplicationVersionId"],
            _code_location(after_refusal).get("ObjectVersion")) == (1, first), (
        "the refused update changed the application: version "
        f"{after_refusal['ApplicationVersionId']!r}, code version matches the first upload: "
        f"{_code_location(after_refusal).get('ObjectVersion') == first}")

    moved = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=1,
        ApplicationConfigurationUpdate={"ApplicationCodeConfigurationUpdate": {
            "CodeContentUpdate": {"S3ContentLocationUpdate": {
                "BucketARNUpdate": bucket_arn, "FileKeyUpdate": _KEY,
                "ObjectVersionUpdate": second}}}})["ApplicationDetail"]
    assert moved["ApplicationVersionId"] == 2, (
        f"the code update produced version {moved['ApplicationVersionId']!r}, expected 2")

    now = _code_location(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert (now.get("FileKey"), now.get("ObjectVersion") == second) == (_KEY, True), (
        f"after naming the second upload the code location is key {now.get('FileKey')!r}, "
        f"version is the second upload: {now.get('ObjectVersion') == second}")

    past = _code_location(kda.describe_application_version(
        ApplicationName=app, ApplicationVersionId=1)["ApplicationVersionDetail"])
    assert past.get("ObjectVersion") == first, (
        "application version 1 no longer names the first upload: it names "
        f"{'the second upload' if past.get('ObjectVersion') == second else past.get('ObjectVersion')!r}")

    unpinned = kda.update_application(
        ApplicationName=app, CurrentApplicationVersionId=2,
        ApplicationConfigurationUpdate={"ApplicationCodeConfigurationUpdate": {
            "CodeContentUpdate": {"S3ContentLocationUpdate": {
                "BucketARNUpdate": bucket_arn, "FileKeyUpdate": _KEY}}}})["ApplicationDetail"]
    loose = _code_location(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert (unpinned["ApplicationVersionId"], loose.get("FileKey"), "ObjectVersion" in loose) == (
        3, _KEY, False), (
        f"an update naming the key without a version gave version "
        f"{unpinned['ApplicationVersionId']!r} and code location fields {sorted(loose)!r}; "
        "expected version 3 with no object version")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
