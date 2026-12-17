"""report-export-is-written-by-the-project-service-role-under-the-customer-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-export-is-written-by-the-project-service-role-under-the-customer-key"
GROUP = "report-export"
SERVICES = ["codebuild", "kms"]

_LABEL = "codebuild-report-export-key"
_IMAGE = "aws/codebuild/standard:7.0"


def _guard(undo, *gone_codes: str):
    """Wrap a delete so only the resource's own not-found codes count as already gone."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _retire_key(kms, key_id: str) -> None:
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _halt_build(cb, holder: dict) -> None:
    """Stop the build if it is still running, then wait until CodeBuild reports it complete."""
    if not holder.get("id"):
        return
    if not cb.batch_get_builds(ids=[holder["id"]])["builds"][0].get("buildComplete"):
        try:
            cb.stop_build(id=holder["id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    deadline = time.monotonic() + 45
    while True:
        if cb.batch_get_builds(ids=[holder["id"]])["builds"][0].get("buildComplete"):
            return
        if time.monotonic() > deadline:
            raise AssertionError("build did not reach a complete state within 45 s of StopBuild")
        time.sleep(2)


def _exported_keys(s3, bucket: str, prefix: str) -> list:
    return [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", [])]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A report group's S3 export is uploaded with the project's service role, the only principal
    the bucket lets write, and lands SSE-KMS under the report group's customer key.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/report-group-export-settings.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    cb = ctx.client("codebuild")

    key = kms.create_key(
        Description="sim2real codebuild report export key",
        Tags=[{"TagKey": "sim2real", "TagValue": _LABEL}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _retire_key(kms, k))

    bucket = ctx.unique_name("sim2real-xsvc-cbrep-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_guard(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    role = ctx.unique_name("sim2real-xsvc-cbrep-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: _drop_role(iam, role), "NoSuchEntity"))

    group = cb.create_report_group(
        name=ctx.unique_name("sim2real-xsvc-cbrep-rg-"), type="TEST",
        exportConfig={"exportConfigType": "S3", "s3Destination": {
            "bucket": bucket, "path": "exports", "packaging": "NONE",
            "encryptionKey": key["Arn"], "encryptionDisabled": False}},
        tags=[{"key": "sim2real", "value": _LABEL}],
    )["reportGroup"]
    ctx.on_cleanup(_guard(lambda: cb.delete_report_group(arn=group["arn"], deleteReports=True),
                          "ResourceNotFoundException"))

    iam.put_role_policy(RoleName=role, PolicyName="report-export", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                        "codebuild:BatchPutTestCases"],
             "Resource": group["arn"]},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt"],
             "Resource": key["Arn"]},
        ],
    }))
    # Only the service role may write objects, so an export that lands was written by it.
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OnlyTheServiceRoleWrites", "Effect": "Deny", "Principal": "*",
            "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"ArnNotEquals": {"aws:PrincipalArn": role_arn}},
        }],
    }))
    caller = sts.get_caller_identity()["Arn"]
    probe_key = "exports/probe.txt"
    # A new bucket policy applies after a short delay: write until it is refused, removing
    # any probe that still lands so only the export can sit under exports/.
    for attempt in range(10):
        try:
            s3.put_object(Bucket=bucket, Key=probe_key, Body=b"x")
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        s3.delete_object(Bucket=bucket, Key=probe_key)
        if attempt == 9:
            raise AssertionError(
                "the bucket policy still let another principal write after 10 attempts"
            )
        time.sleep(min(2 ** attempt, 10))
    assert got == ("AccessDenied", (
        f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
        f"\"arn:aws:s3:::{bucket}/{probe_key}\" with an explicit deny in a "
        f"resource-based policy"
    )), f"a write by the check's own principal answered {got!r}"

    case = ctx.unique_name("case_")
    xml = (
        '<testsuites><testsuite name="exported" tests="1" failures="0">'
        f'<testcase name="{case}" classname="exported.suite" time="0.01"/>'
        "</testsuite></testsuites>"
    )
    buildspec = (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        f"      - printf '%s' '{xml}' > junit.xml\n"
        "reports:\n"
        f'  "{group["arn"]}":\n'
        "    files:\n"
        "      - junit.xml\n"
        "    file-format: JUNITXML\n"
    )
    name = ctx.unique_name("sim2real-xsvc-cbrep-proj-")
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                timeoutInMinutes=5,
                tags=[{"key": "sim2real", "value": _LABEL}],
            )
            break
        except ClientError as exc:
            # A just-created role can be refused as not assumable until IAM propagates.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_guard(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    holder: dict = {}
    ctx.on_cleanup(lambda: _halt_build(cb, holder))
    holder["id"] = cb.start_build(projectName=name)["build"]["id"]
    deadline = time.monotonic() + min(600.0, (ctx.time_left() or 900.0) - 150)
    while True:
        build = cb.batch_get_builds(ids=[holder["id"]])["builds"][0]
        if build.get("buildComplete"):
            break
        assert time.monotonic() < deadline, f"build still {build.get('currentPhase')!r}"
        time.sleep(2)
    phases = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}; phases {phases!r}"
    )
    reports = build.get("reportArns") or []
    assert len(reports) == 1, f"the build should produce one report, got {reports!r}"

    # The export is written after the report is ingested; poll the bucket for it.
    deadline = time.monotonic() + 120
    while True:
        exported = _exported_keys(s3, bucket, "exports/")
        if exported or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(exported) == 1, f"expected one exported raw file under exports/, got {exported!r}"

    head = s3.head_object(Bucket=bucket, Key=exported[0])
    sealed_with = (head.get("ServerSideEncryption"), head.get("SSEKMSKeyId"))
    assert sealed_with == ("aws:kms", key["Arn"]), (
        f"the export should be SSE-KMS under the report group's key; got {sealed_with!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=exported[0])["Body"].read().decode()
    assert body == xml, f"the exported raw file should be the build's JUnit XML, got {body!r}"

    report = cb.batch_get_reports(reportArns=reports)["reports"][0]
    destination = report.get("exportConfig", {}).get("s3Destination", {})
    assert (destination.get("bucket"), destination.get("encryptionKey")) == (bucket, key["Arn"]), (
        f"the report should record the group's export destination, got {destination!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
