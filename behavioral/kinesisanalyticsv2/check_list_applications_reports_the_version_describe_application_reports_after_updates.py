"""list-applications-reports-the-version-describe-application-reports-after-updates."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-applications-reports-the-version-describe-application-reports-after-updates"
GROUP = "application-versions"
SERVICES = ["kinesisanalyticsv2"]

_RUNTIME = "FLINK-1_20"
_RUN_OPTIONS = {"PropertyGroupId": "kinesis.analytics.flink.run.options",
                "PropertyMap": {"python": "entry.py"}}


def _forgiving(undo, *gone: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as already gone."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return _do


def _remove_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _remove_application(kda, name: str) -> None:
    """DeleteApplication with the creation stamp it needs, then wait until it no longer describes."""
    stamp = kda.describe_application(ApplicationName=name)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=name, CreateTimestamp=stamp)
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        try:
            kda.describe_application(ApplicationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application {name} still describes 180s after DeleteApplication")


def _code_and_role(ctx, s3, iam, label) -> tuple[dict, str]:
    """A bucket holding a PyFlink zip and a role the service may assume to read it."""
    bucket = ctx.unique_name("sim2real-kda-ver-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_forgiving(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": label})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("entry.py", "print('version listing fixture')\n")
    s3.put_object(Bucket=bucket, Key="v/code.zip", Body=blob.getvalue())

    role = ctx.unique_name("sim2real-kda-ver-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=label,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_forgiving(lambda: _remove_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN not of the IAM role form for the new role: {role_arn!r}")
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName="code-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/v/code.zip"}]}))
    code = {"CodeContentType": "ZIPFILE", "CodeContent": {"S3ContentLocation": {
        "BucketARN": f"arn:{partition}:s3:::{bucket}", "FileKey": "v/code.zip"}}}
    return code, role_arn


def _create(kda, **request) -> dict:
    """CreateApplication, retried a bounded number of times while the new role is not assumable."""
    for attempt in range(10):
        try:
            return kda.create_application(**request)["ApplicationDetail"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidArgumentException" or "assume the role" not in err["Message"]:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role was never assumable by the service")


def _summaries(kda, name: str) -> list[dict]:
    """Every ListApplications summary carrying ``name``, across all pages."""
    found, token = [], None
    while True:
        page = kda.list_applications(**({"NextToken": token} if token else {}))
        found += [s for s in page["ApplicationSummaries"] if s["ApplicationName"] == name]
        token = page.get("NextToken")
        if not token:
            return found


def _listed_at(kda, name: str, version: int) -> dict:
    """Poll ListApplications until the application's one summary reports ``version``."""
    deadline = time.monotonic() + 60.0
    while True:
        rows = _summaries(kda, name)
        if len(rows) == 1 and rows[0]["ApplicationVersionId"] == version:
            return rows[0]
        if time.monotonic() >= deadline:
            raise AssertionError(f"ListApplications rows for the application after 60s: {rows!r}, "
                                 f"wanted one at version {version}")
        time.sleep(2)


def _settings(mode: str) -> dict:
    return {"PropertyGroups": [
        _RUN_OPTIONS, {"PropertyGroupId": "job.settings", "PropertyMap": {"mode": mode}}]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each UpdateApplication advances the current version, and ListApplications reports the same
    current version, ARN and status as DescribeApplication; every earlier version stays listed.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/apiv2/API_ListApplications.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    code, role_arn = _code_and_role(ctx, ctx.client("s3"), ctx.client("iam"), label)

    app = ctx.unique_name("sim2real-kda-ver-app-")
    made = _create(
        kda, ApplicationName=app, RuntimeEnvironment=_RUNTIME, ServiceExecutionRole=role_arn,
        ApplicationConfiguration={"ApplicationCodeConfiguration": code,
                                  "EnvironmentProperties": {"PropertyGroups": [_RUN_OPTIONS]}},
        Tags=label,
    )
    ctx.on_cleanup(_forgiving(lambda: _remove_application(kda, app), "ResourceNotFoundException"))
    arn = made["ApplicationARN"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesisanalytics:{re.escape(ctx.region)}:{ctx.account}:application/"
        + re.escape(app), arn), f"CreateApplication returned ARN of shape {arn!r}"

    row = _listed_at(kda, app, 1)
    assert (row["ApplicationARN"], row["ApplicationStatus"], row["RuntimeEnvironment"]) == (
        arn, "READY", _RUNTIME), f"ListApplications summary of the new application: {row!r}"

    version = made["ApplicationVersionId"]
    for mode in ("first", "second"):
        updated = kda.update_application(
            ApplicationName=app, CurrentApplicationVersionId=version,
            ApplicationConfigurationUpdate={"EnvironmentPropertyUpdates": _settings(mode)},
        )["ApplicationDetail"]
        assert updated["ApplicationVersionId"] == version + 1, (
            f"an update from version {version} answered {updated['ApplicationVersionId']!r}")
        version = updated["ApplicationVersionId"]

    detail = kda.describe_application(ApplicationName=app)["ApplicationDetail"]
    assert detail["ApplicationVersionId"] == 3, (
        f"DescribeApplication reports version {detail['ApplicationVersionId']!r} after two updates")
    groups = {g["PropertyGroupId"]: g["PropertyMap"] for g in detail[
        "ApplicationConfigurationDescription"]["EnvironmentPropertyDescriptions"][
        "PropertyGroupDescriptions"]}
    assert groups.get("job.settings") == {"mode": "second"}, (
        f"the current version's property groups read {groups!r}")

    row = _listed_at(kda, app, detail["ApplicationVersionId"])
    assert (row["ApplicationARN"], row["ApplicationStatus"]) == (arn, detail["ApplicationStatus"]), (
        f"ListApplications summary {row!r} disagrees with DescribeApplication's ARN and status "
        f"{detail['ApplicationStatus']!r}")

    versions, token = set(), None
    while True:
        page = kda.list_application_versions(ApplicationName=app, **(
            {"NextToken": token} if token else {}))
        versions |= {v["ApplicationVersionId"] for v in page["ApplicationVersionSummaries"]}
        token = page.get("NextToken")
        if not token:
            break
    assert versions == {1, 2, 3}, f"ListApplicationVersions lists versions {sorted(versions)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
