"""codebuild-report-group-exports-the-raw-test-results-to-s3-through-the-service-role."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-report-group-exports-the-raw-test-results-to-s3-through-the-service-role"
GROUP = "reports"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = {"key": "sim2real", "value": "cbrep"}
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
    bucket = ctx.unique_name("sim2real-xsvc-cbrep-").lower()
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
    role = ctx.unique_name("sim2real-xsvc-cbrep-")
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


def _objects(s3, bucket: str, prefix: str) -> list:
    return sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix) for o in page.get("Contents", []))


def _drop_report_group(cb, arn: str) -> None:
    cb.delete_report_group(arn=arn, deleteReports=True)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """A report group exporting to S3 receives the raw test result file a build reported,
    byte for byte, written through the project's service role into the configured path.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    group = cb.create_report_group(
        name=ctx.unique_name("sim2real-xsvc-cbrep-"), type="TEST",
        exportConfig={"exportConfigType": "S3", "s3Destination": {
            "bucket": bucket, "path": "raw", "packaging": "NONE", "encryptionDisabled": True}},
        tags=[_LABEL])["reportGroup"]
    ctx.on_cleanup(_teardown(lambda arn=group["arn"]: _drop_report_group(cb, arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws:codebuild:{re.escape(ctx.region)}:{ctx.account}:report-group/"
        rf"{re.escape(group['name'])}", group["arn"]), f"report group arn {group['arn']!r}"

    role_arn = _make_role(ctx, iam, bucket, ({
        "Effect": "Allow",
        "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                   "codebuild:BatchPutTestCases"],
        "Resource": group["arn"]},))
    project = _make_project(ctx, cb, {
        "name": ctx.unique_name("sim2real-xsvc-cbrep-"),
        "source": {"type": "NO_SOURCE", "buildspec": (
            "version: 0.2\n"
            "phases:\n"
            "  build:\n"
            "    commands:\n"
            "      - mkdir -p results\n"
            "      - printf '%s' \"$JUNIT\" > results/unit.xml\n"
            "reports:\n"
            f"  {group['arn']}:\n"
            "    files:\n"
            "      - unit.xml\n"
            "    base-directory: results\n"
            "    file-format: JUNITXML\n")},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "timeoutInMinutes": 10,
        "tags": [_LABEL],
    })

    case = ctx.unique_name("case-")
    junit = (f'<?xml version="1.0" encoding="UTF-8"?><testsuites><testsuite name="suite" '
             f'tests="1" failures="0"><testcase classname="unit" name="{case}" time="0.1"/>'
             f'</testsuite></testsuites>')
    holder: dict = {}
    ctx.on_cleanup(lambda: _stop_and_drain(cb, holder))
    build = cb.start_build(projectName=project, environmentVariablesOverride=[
        {"name": "JUNIT", "value": junit, "type": "PLAINTEXT"}])["build"]
    holder["id"] = build["id"]
    assert re.fullmatch(rf"{re.escape(project)}:{_UUID}", build["id"]), (
        f"build id {build['id']!r} is not '<project>:<uuid>'")
    final = _settle(ctx, cb, build["id"])
    phases = [(p["phaseType"], p.get("phaseStatus")) for p in final.get("phases", [])]
    assert final["buildStatus"] == "SUCCEEDED", (
        f"the reporting build ended {final['buildStatus']!r}; phases {phases!r}")
    arns = final.get("reportArns", [])
    assert len(arns) == 1, f"the build names {len(arns)} report(s), expected one"
    shape = re.fullmatch(rf"arn:aws:codebuild:{re.escape(ctx.region)}:{ctx.account}:report/"
                         rf"{re.escape(group['name'])}:({_UUID})", arns[0])
    assert shape, (
        "the build's report ARN is not arn:aws:codebuild:<region>:<account>:report/<group>:<uuid>")
    report = cb.batch_get_reports(reportArns=arns)["reports"][0]
    assert report["reportGroupArn"] == group["arn"], "the report belongs to another group"
    dest = report["exportConfig"]["s3Destination"]
    assert (dest["bucket"], dest["path"]) == (bucket, "raw"), (
        f"the report exports to {dest!r}, expected the group's bucket and path 'raw'")

    deadline = time.monotonic() + _cap(ctx, _SETUP_BUDGET_S)
    keys = _objects(s3, bucket, "raw/")
    while not keys and time.monotonic() < deadline:
        time.sleep(2)
        keys = _objects(s3, bucket, "raw/")
    name = group["name"]
    report_uuid = shape.group(1)
    assert keys == [f"raw/{name}/TEST/{name}-{report_uuid}/{name}-raw/unit.xml"], (
        f"raw export keys {keys!r}, expected one file under raw/<group>/TEST/<group>-<report>/")
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read().decode()
    assert body == junit, f"the exported raw file holds {body[:200]!r}, not the file the build wrote"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
