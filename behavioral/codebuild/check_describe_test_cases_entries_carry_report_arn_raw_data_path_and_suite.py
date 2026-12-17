"""describe-test-cases-entries-carry-report-arn-raw-data-path-and-suite."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-test-cases-entries-carry-report-arn-raw-data-path-and-suite"
GROUP = "reports"
SERVICES = ["codebuild"]

_LABEL = "codebuild-test-case-fields"
_DROP = "srcdir"
_SRC_FILE = "srcdir.txt"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_ASSUME_REFUSED = (
    "CodeBuild is not authorized to perform: sts:AssumeRole on service role. Please verify that: "
    "1) The provided service role exists, 2) The role name is case-sensitive and matches exactly, "
    "and 3) The role has the necessary trust policy configured."
)
# Two suites in one file, so each case must name the suite it came from; times are in seconds.
# The failure text, which CodeBuild reports as the case message, carries the build's source
# directory; the build also stores that directory in an S3 artifact the check reads back.
_JUNIT = (
    '<testsuites>'
    '<testsuite name="ingest_left" tests="1"><testcase classname="pkg.Left" name="left_case" time="0.25"/></testsuite>'
    '<testsuite name="ingest_right" tests="1"><testcase classname="pkg.Right" name="right_case" time="1.5">'
    '<failure message="right side failed">%s</failure></testcase></testsuite>'
    "</testsuites>"
)


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _drop_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    if listed:
        s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _build_role(ctx, report_group_arn: str, bucket: str) -> str:
    """A role CodeBuild may assume, allowed only to write reports into ``report_group_arn`` and
    artifacts into ``bucket``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cb-fields-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="reports-and-artifacts", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                       "codebuild:BatchPutTestCases"],
            "Resource": report_group_arn}, {
            "Effect": "Allow", "Action": ["s3:PutObject"],
            "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}/*"}, {
            "Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
            "Resource": f"arn:{arn.split(':')[1]}:s3:::{bucket}"}]}))
    # fixed-wait: IAM exposes no signal that a new inline policy is in force for the build.
    time.sleep(10)
    return arn


def _make_project(ctx, cb, role_arn: str, buildspec: str, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cb-fields-")
    spec = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "S3", "location": bucket, "name": _DROP, "packaging": "NONE",
                      "namespaceType": "NONE"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }
    for attempt in range(10):
        try:
            cb.create_project(**spec)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidInputException", _ASSUME_REFUSED):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    return name


def _run_build(ctx, cb, project: str) -> dict:
    """Start a build, stop it in cleanup, and poll until CodeBuild marks it complete."""
    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(_gone(lambda: cb.stop_build(id=build_id), "ResourceNotFoundException"))
    left = ctx.time_left()
    cap = 420.0 if left is None else max(5.0, min(420.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build.get("buildComplete"):
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build never completed in {cap:.0f}s; last {build['buildStatus']!r}")
        time.sleep(2)


def _cases(cb, report_arn: str) -> list:
    out, token = [], None
    while True:
        page = cb.describe_test_cases(reportArn=report_arn,
                                      **({"nextToken": token} if token else {}))
        out.extend(page["testCases"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Each ingested JUnit case is listed under the build's report ARN with its name, status,
    suite, classname prefix, duration converted to nanoseconds and the raw file it came from.
    """
    cb = ctx.client("codebuild")
    group = cb.create_report_group(
        name=ctx.unique_name("sim2real-cb-fields-rg-"), type="TEST",
        exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]
    ctx.on_cleanup(_gone(lambda: cb.delete_report_group(arn=group["arn"], deleteReports=True),
                         "ResourceNotFoundException"))

    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cb-fields-out-").lower()
    where = ({} if ctx.region == "us-east-1"
             else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))

    raw_file = "junit-out.xml"
    buildspec = json.dumps({
        "version": 0.2,
        "phases": {"build": {"commands": [
            "mkdir -p results", f"printf '{_JUNIT}' \"$CODEBUILD_SRC_DIR\" > results/{raw_file}",
            f"printf '%s' \"$CODEBUILD_SRC_DIR\" > {_SRC_FILE}"]}},
        "reports": {group["arn"]: {"files": [raw_file], "base-directory": "results",
                                   "file-format": "JUNITXML"}},
        "artifacts": {"files": [_SRC_FILE]},
    })
    project = _make_project(ctx, cb, _build_role(ctx, group["arn"], bucket), buildspec, bucket)
    build = _run_build(ctx, cb, project)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build only writes a file, yet ended {build['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    report_arns = build.get("reportArns", [])
    assert len(report_arns) == 1, f"one report group was named, reports were {len(report_arns)}"
    report_arn = report_arns[0]
    shape = (rf"arn:[^:]+:codebuild:{re.escape(ctx.region)}:{ctx.account}:report/"
             rf"{re.escape(group['name'])}:[0-9a-f-]{{36}}")
    assert re.fullmatch(shape, report_arn), (
        f"the report ARN is not report/<group name>:<uuid> in this region and account: {report_arn!r}"
    )

    cases = {c["name"]: c for c in _cases(cb, report_arn)}
    assert sorted(cases) == ["left_case", "right_case"], f"listed cases {sorted(cases)!r}"
    seen = {n: (c["reportArn"], c["status"], c.get("testSuiteName"), c.get("prefix"),
                c.get("durationInNanoSeconds")) for n, c in cases.items()}
    assert seen == {
        "left_case": (report_arn, "SUCCEEDED", "ingest_left", "pkg.Left", 250_000_000),
        "right_case": (report_arn, "FAILED", "ingest_right", "pkg.Right", 1_500_000_000),
    }, f"test case fields were {seen!r}"
    stored = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert stored == [f"{_DROP}/{_SRC_FILE}"], f"the build stored artifact keys {stored!r}"
    src_dir = s3.get_object(Bucket=bucket, Key=stored[0])["Body"].read().decode()
    assert src_dir.startswith("/") and len(src_dir) > 1, (
        f"the build wrote a source directory that is not an absolute path: {src_dir!r}"
    )
    message = cases["right_case"].get("message")
    assert message == src_dir, (
        f"the failed case's message was {message!r}, expected the failure text {src_dir!r}"
    )
    expected_path = f"{src_dir}/results/{raw_file}"
    raw = {n: c.get("testRawDataPath") for n, c in cases.items()}
    assert raw == {"left_case": expected_path, "right_case": expected_path}, (
        f"testRawDataPath per case was {raw!r}, expected the ingested file {expected_path!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
