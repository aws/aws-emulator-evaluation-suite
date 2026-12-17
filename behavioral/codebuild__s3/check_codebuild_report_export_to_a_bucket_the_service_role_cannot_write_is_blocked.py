"""codebuild-report-export-to-a-bucket-the-service-role-cannot-write-is-blocked."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-report-export-to-a-bucket-the-service-role-cannot-write-is-blocked"
GROUP = "reports"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = {"key": "sim2real", "value": "cbrepdeny"}
_BUILD_BUDGET_S = 600
_SETUP_BUDGET_S = 120
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 60.0))


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-cbrepdeny-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "1"}]})
    return bucket


def _drop_role(iam, role: str) -> None:
    for pol in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=pol)
    iam.delete_role(RoleName=role)


def _make_role(ctx, iam, bucket: str, extra: tuple = ()) -> str:
    role = ctx.unique_name("sim2real-xsvc-cbrepdeny-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "1"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        "CreateRole answered an ARN that is not arn:aws:iam::<account>:role/<name>")
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:PutObject", "s3:GetObject", "s3:GetBucketAcl", "s3:GetBucketLocation",
                   "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}, *extra]}
    iam.put_role_policy(RoleName=role, PolicyName="build-access",
                        PolicyDocument=json.dumps(grant))
    return arn


def _make_project(ctx, cb, spec: dict) -> str:
    """CreateProject, retried while the new role's trust is not yet visible to CodeBuild."""
    deadline = time.monotonic() + _cap(ctx, _SETUP_BUDGET_S)
    for attempt in range(10):
        try:
            name = cb.create_project(**spec)["project"]["name"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]
                    or time.monotonic() > deadline or attempt == 9):
                raise
            time.sleep(min(2.0 * (attempt + 1), 8.0))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    return name


def _stop_and_drain(cb, holder: dict) -> None:
    """Stop a build still running and wait until it is complete, so its role outlives it."""
    if not holder.get("id"):
        return
    build = cb.batch_get_builds(ids=[holder["id"]])["builds"][0]
    if not build["buildComplete"]:
        try:
            cb.stop_build(id=holder["id"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    deadline = time.monotonic() + 240
    while not cb.batch_get_builds(ids=[holder["id"]])["builds"][0]["buildComplete"]:
        if time.monotonic() > deadline:
            raise AssertionError("a stopped build never reported buildComplete")
        time.sleep(2)


def _settle(ctx, cb, build_id: str) -> dict:
    """Poll BatchGetBuilds until buildComplete, backing off from 2 s; raise at the deadline."""
    deadline = time.monotonic() + _cap(ctx, _BUILD_BUDGET_S)
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed {build['buildStatus']!r} past the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _objects(s3, bucket: str) -> list:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket) for o in page.get("Contents", []))


def _second_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-cbrepdeny-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    conf = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **conf)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "1"}]})
    return bucket


def _report_group(ctx, cb, bucket: str) -> dict:
    group = cb.create_report_group(
        name=ctx.unique_name("sim2real-xsvc-cbrepdeny-"), type="TEST",
        exportConfig={"exportConfigType": "S3", "s3Destination": {
            "bucket": bucket, "path": "raw", "packaging": "NONE", "encryptionDisabled": True}},
        tags=[_LABEL])["reportGroup"]
    ctx.on_cleanup(_teardown(lambda arn=group["arn"]: cb.delete_report_group(
        arn=arn, deleteReports=True), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws:codebuild:{re.escape(ctx.region)}:{ctx.account}:report-group/"
                        rf"{re.escape(group['name'])}", group["arn"]), (
        "CreateReportGroup answered an ARN that is not "
        "arn:aws:codebuild:<region>:<account>:report-group/<name>")
    return group


def _denied_upload(build: dict) -> bool:
    """Whether a build failed only in UPLOAD_ARTIFACTS with a CLIENT_ERROR, as an S3 denial ends."""
    upload = {p["phaseType"]: p for p in build.get("phases", [])}.get("UPLOAD_ARTIFACTS", {})
    codes = [c.get("statusCode") for c in upload.get("contexts", [])]
    return (build["buildStatus"], upload.get("phaseStatus"), codes) == (
        "FAILED", "FAILED", ["CLIENT_ERROR"])


def _build(ctx, cb, project: str, junit: str) -> dict:
    holder: dict = {}
    ctx.on_cleanup(lambda: _stop_and_drain(cb, holder))
    build = cb.start_build(projectName=project, environmentVariablesOverride=[
        {"name": "JUNIT", "value": junit, "type": "PLAINTEXT"}])["build"]
    holder["id"] = build["id"]
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", build["id"]), (
        f"build id {build['id']!r} is not '<project>:<uuid>'")
    return _settle(ctx, cb, build["id"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Raw test results reach a report group's S3 bucket only when the project's service role may
    write there: the denied bucket stays empty while its twin fills, and fills once access is granted.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    allowed = _make_bucket(ctx, s3)
    denied = _second_bucket(ctx, s3)
    open_group = _report_group(ctx, cb, allowed)
    shut_group = _report_group(ctx, cb, denied)
    reach = {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{denied}"}
    reports = {"Effect": "Allow",
               "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                          "codebuild:BatchPutTestCases"],
               "Resource": [open_group["arn"], shut_group["arn"]]}
    role_arn = _make_role(ctx, iam, allowed, (reach, reports))
    role_name = role_arn.rsplit("/", 1)[1]
    spec = "version: 0.2\nphases:\n  build:\n    commands:\n"
    spec += "      - mkdir -p results\n      - printf '%s' \"$JUNIT\" > results/unit.xml\n"
    spec += "reports:\n"
    for grp in (open_group, shut_group):
        spec += (f"  {grp['arn']}:\n    files:\n      - unit.xml\n"
                 "    base-directory: results\n    file-format: JUNITXML\n")
    project = _make_project(ctx, cb, {
        "name": ctx.unique_name("sim2real-xsvc-cbrepdeny-"),
        "source": {"type": "NO_SOURCE", "buildspec": spec},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "timeoutInMinutes": 10,
        "tags": [_LABEL],
    })

    junit = (f'<?xml version="1.0" encoding="UTF-8"?><testsuites><testsuite name="suite" '
             f'tests="1" failures="0"><testcase classname="unit" '
             f'name="{ctx.unique_name("case-")}" time="0.1"/></testsuite></testsuites>')
    first = _build(ctx, cb, project, junit)
    phases = {p["phaseType"]: p for p in first.get("phases", [])}
    upload = phases["UPLOAD_ARTIFACTS"]
    status_codes = [c.get("statusCode") for c in upload.get("contexts", [])]
    assert (first["buildStatus"], upload.get("phaseStatus"), status_codes) == (
        "FAILED", "FAILED", ["CLIENT_ERROR"]), (
        f"with one export bucket denied the build ended {first['buildStatus']!r}, "
        f"UPLOAD_ARTIFACTS {upload.get('phaseStatus')!r} {status_codes!r}")
    report_arns = first.get("reportArns", [])
    groups = "|".join(re.escape(g["name"]) for g in (open_group, shut_group))
    shaped = [a for a in report_arns if re.fullmatch(
        rf"arn:aws:codebuild:{re.escape(ctx.region)}:{ctx.account}:report/(?:{groups}):{_UUID}", a)]
    assert len(report_arns) == 2 and shaped == report_arns, (
        f"the build names {len(report_arns)} report ARN(s), {len(shaped)} shaped "
        "arn:aws:codebuild:<region>:<account>:report/<group>:<uuid>; expected two")
    built = cb.batch_get_reports(reportArns=report_arns)["reports"]
    by_group = {r["reportGroupArn"]: r["status"] for r in built}
    assert by_group == {open_group["arn"]: "SUCCEEDED", shut_group["arn"]: "SUCCEEDED"}, (
        f"report statuses by group {sorted(by_group.values())!r}; both test runs must be ingested")

    deadline = time.monotonic() + _cap(ctx, _SETUP_BUDGET_S)
    opened = _objects(s3, allowed)
    while not opened and time.monotonic() < deadline:
        time.sleep(2)
        opened = _objects(s3, allowed)
    assert len(opened) == 1, f"the permitted bucket holds {opened!r}, expected one raw file"
    body = s3.get_object(Bucket=allowed, Key=opened[0])["Body"].read().decode()
    assert body == junit, f"the permitted export holds {body[:200]!r}"
    shut = _objects(s3, denied)
    assert shut == [], f"the bucket the role may not write received {shut!r}"

    iam.put_role_policy(RoleName=role_name, PolicyName="denied-bucket-write",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow", "Action": "s3:PutObject",
                            "Resource": f"arn:aws:s3:::{denied}/*"}]}))
    # A fresh role grant takes effect after IAM propagation, which nothing reports; only the
    # denial it leaves behind is retried, and only until the deadline.
    deadline = time.monotonic() + _cap(ctx, _SETUP_BUDGET_S)
    for _ in range(6):
        again = _build(ctx, cb, project, junit)
        if not _denied_upload(again) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert again["buildStatus"] == "SUCCEEDED", (
        f"after granting s3:PutObject the build still ended {again['buildStatus']!r}")
    shut = _objects(s3, denied)
    assert len(shut) == 1 and shut[0].endswith("-raw/unit.xml"), (
        f"after the grant the second bucket holds {shut!r}, expected one raw unit.xml")
    body = s3.get_object(Bucket=denied, Key=shut[0])["Body"].read().decode()
    assert body == junit, f"the newly permitted export holds {body[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
