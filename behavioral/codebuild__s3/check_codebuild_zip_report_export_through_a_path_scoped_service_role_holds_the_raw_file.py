"""codebuild-zip-report-export-through-a-path-scoped-service-role-holds-the-raw-file."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-zip-report-export-through-a-path-scoped-service-role-holds-the-raw-file"
GROUP = "test-reports"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-zip-report-export"
_EXPORT_PATH = "zipped-results"


def _safe(fn, *missing):
    """A cleanup that raises on every failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _sweep_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        present = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if present:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": present})
    s3.delete_bucket(Bucket=bucket)


def _sweep_role(iam, role, policy):
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _terminal(cb, build_id, budget_s):
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if got["buildComplete"]:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {got['currentPhase']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.4, 8.0)


def _wind_down(cb, build_id):
    """Stop the build if it runs and wait until it ends, so the role it runs as outlives it."""
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidInputException", "ResourceNotFoundException"):
            raise
    _terminal(cb, build_id, 240)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A ZIP-packaged S3 export is written with the project's service role, whose only S3 grant
    is the group's path, and the archive holds the raw report file with the bytes the build wrote.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/test-permissions.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbzip-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_safe(lambda: _sweep_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    group_name = ctx.unique_name("sim2real-xsvc-cbzip-rg-")
    role = ctx.unique_name("sim2real-xsvc-cbzip-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_safe(lambda: _sweep_role(iam, role, "zip-export"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="zip-export", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow",
             "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                        "codebuild:BatchPutTestCases"],
             "Resource": f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report-group/{group_name}"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/{_EXPORT_PATH}/{group_name}/*"}]}))

    group = cb.create_report_group(
        name=group_name, type="TEST",
        exportConfig={"exportConfigType": "S3",
                      "s3Destination": {"bucket": bucket, "path": _EXPORT_PATH,
                                        "packaging": "ZIP"}},
        tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]
    ctx.on_cleanup(_safe(lambda a=group["arn"]: cb.delete_report_group(arn=a, deleteReports=True),
                         "ResourceNotFoundException"))
    stored = cb.batch_get_report_groups(reportGroupArns=[group["arn"]])["reportGroups"]
    assert [g["exportConfig"]["s3Destination"]["packaging"] for g in stored] == ["ZIP"], (
        f"report group read back {[g['exportConfig'] for g in stored]!r}")

    names = [ctx.unique_name("zip-a-"), ctx.unique_name("zip-b-")]
    junit = ('<?xml version="1.0"?><testsuites><testsuite name="zip" tests="2" failures="1">'
             f'<testcase classname="zip" name="{names[0]}"/>'
             f'<testcase classname="zip" name="{names[1]}"><failure message="no"/></testcase>'
             '</testsuite></testsuites>')
    spec = {"version": 0.2,
            "phases": {"build": {"commands": ["mkdir -p xml",
                                              f"printf '%s' '{junit}' > xml/suite.xml"]}},
            "reports": {group["arn"]: {"files": ["suite.xml"], "base-directory": "xml",
                                       "file-format": "JUNITXML"}}}
    project = ctx.unique_name("sim2real-xsvc-cbzip-proj-")
    request = {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": json.dumps(spec)},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "timeoutInMinutes": 10,
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }
    pause = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**request)
            break
        except ClientError as exc:
            # Until the new role's trust propagates CodeBuild answers that it cannot assume it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_safe(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _wind_down(cb, build_id))
    left = ctx.time_left()
    final = _terminal(cb, build_id, 600 if left is None else max(30.0, min(600.0, left - 150)))
    # A failing test case fails the report, not the build.
    assert final["buildStatus"] == "SUCCEEDED", (
        f"build ended {final['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in final['phases']]!r}")

    deadline = time.monotonic() + 240
    while True:
        arns = cb.list_reports_for_report_group(reportGroupArn=group["arn"]).get("reports", [])
        reports = cb.batch_get_reports(reportArns=arns)["reports"] if arns else []
        if reports and reports[0]["status"] != "GENERATING":
            break
        assert time.monotonic() < deadline, f"report still generating: {reports!r}"
        time.sleep(2)
    assert len(reports) == 1, f"one build produced {len(reports)} reports"
    report = reports[0]
    assert report["status"] == "FAILED", f"a report with a failing case ended {report['status']!r}"
    summary = report["testSummary"]
    assert (summary["total"], summary["statusCounts"]["SUCCEEDED"],
            summary["statusCounts"]["FAILED"]) == (2, 1, 1), f"test summary was {summary!r}"

    report_id = report["arn"].rsplit(":", 1)[1]
    key = f"{_EXPORT_PATH}/{group_name}/TEST/{group_name}-{report_id}/{group_name}-raw"
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    assert keys == [key], f"bucket holds {sorted(keys)!r}; expected the one archive {key!r}"
    blob = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        members = archive.namelist()
        assert members == ["suite.xml"], f"the archive holds {members!r}, expected the raw file"
        inner = archive.read("suite.xml").decode()
    assert inner == junit, f"zipped raw file holds {inner!r}, expected what the build wrote"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
