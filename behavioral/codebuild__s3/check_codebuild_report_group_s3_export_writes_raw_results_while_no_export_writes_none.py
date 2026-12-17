"""codebuild-report-group-s3-export-writes-raw-results-while-no-export-writes-none."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-report-group-s3-export-writes-raw-results-while-no-export-writes-none"
GROUP = "test-reports"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-report-export-kinds"


def _tolerant(fn, *missing):
    """A teardown that accepts only ``missing`` codes as proof the resource is gone."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _clear_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        listed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if listed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": listed})
    s3.delete_bucket(Bucket=bucket)


def _clear_role(iam, role, policy):
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _finished_build(cb, build_id, budget_s):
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


def _end_build(cb, build_id):
    """Stop the build if it runs and wait until it ends, before its role and groups go."""
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidInputException", "ResourceNotFoundException"):
            raise
    _finished_build(cb, build_id, 240)


def _settled_report(cb, group_arn, budget_s=240.0):
    """The group's one report once it has left GENERATING."""
    deadline = time.monotonic() + budget_s
    while True:
        arns = cb.list_reports_for_report_group(reportGroupArn=group_arn).get("reports", [])
        reports = cb.batch_get_reports(reportArns=arns)["reports"] if arns else []
        if reports and all(r["status"] != "GENERATING" for r in reports):
            assert len(reports) == 1, f"one build produced {len(reports)} reports in a group"
            return reports[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"report not settled after {budget_s:.0f}s: "
                                 f"{[r['status'] for r in reports]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """One build reports the same JUnit file to two groups: the S3-export group writes the raw
    file to its bucket path byte for byte, while the NO_EXPORT group records the test cases only.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbrep-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_tolerant(lambda: _clear_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    stem = ctx.unique_name("sim2real-xsvc-cbrep-rg-")
    role = ctx.unique_name("sim2real-xsvc-cbrep-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: _clear_role(iam, role, "reports"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="reports", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow",
             "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                        "codebuild:BatchPutTestCases"],
             "Resource": f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report-group/{stem}*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/*"}]}))

    exported_name, silent_name = f"{stem}-s3", f"{stem}-none"
    exported = cb.create_report_group(
        name=exported_name, type="TEST",
        exportConfig={"exportConfigType": "S3",
                      "s3Destination": {"bucket": bucket, "path": "raw"}},
        tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]
    ctx.on_cleanup(_tolerant(
        lambda a=exported["arn"]: cb.delete_report_group(arn=a, deleteReports=True),
        "ResourceNotFoundException"))
    silent = cb.create_report_group(
        name=silent_name, type="TEST", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]
    ctx.on_cleanup(_tolerant(
        lambda a=silent["arn"]: cb.delete_report_group(arn=a, deleteReports=True),
        "ResourceNotFoundException"))
    read = {g["name"]: g["exportConfig"] for g in
            cb.batch_get_report_groups(reportGroupArns=[exported["arn"], silent["arn"]])["reportGroups"]}
    assert read[silent_name] == {"exportConfigType": "NO_EXPORT"}, (
        f"NO_EXPORT group read back {read[silent_name]!r}")
    dest = read[exported_name]["s3Destination"]
    assert (read[exported_name]["exportConfigType"], dest["bucket"], dest["path"],
            dest["packaging"]) == ("S3", bucket, "raw", "NONE"), f"S3 group read back {dest!r}"

    case = ctx.unique_name("case-")
    junit = ('<?xml version="1.0"?><testsuites><testsuite name="exports" tests="1">'
             f'<testcase classname="exports" name="{case}"/></testsuite></testsuites>')
    spec = {"version": 0.2,
            "phases": {"build": {"commands": ["mkdir -p results",
                                              f"printf '%s' '{junit}' > results/junit.xml"]}},
            "reports": {arn: {"files": ["junit.xml"], "base-directory": "results",
                              "file-format": "JUNITXML"}
                        for arn in (exported["arn"], silent["arn"])}}
    project = ctx.unique_name("sim2real-xsvc-cbrep-proj-")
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
            # A just-created role is not assumable by CodeBuild until its trust propagates.
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_tolerant(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _end_build(cb, build_id))
    left = ctx.time_left()
    final = _finished_build(cb, build_id, 600 if left is None else max(30.0, min(600.0, left - 180)))
    assert final["buildStatus"] == "SUCCEEDED", (
        f"build ended {final['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in final['phases']]!r}")

    for group in (exported, silent):
        report = _settled_report(cb, group["arn"])
        assert report["status"] == "SUCCEEDED", f"{group['name']} report ended {report['status']!r}"
        assert report["exportConfig"] == read[group["name"]], (
            f"report export config {report['exportConfig']!r} is not its group's")
        cases = cb.describe_test_cases(reportArn=report["arn"])["testCases"]
        assert [(c["name"], c["status"]) for c in cases] == [(case, "SUCCEEDED")], (
            f"{group['name']} recorded test cases {cases!r}")
        if group is exported:
            report_id = report["arn"].rsplit(":", 1)[1]

    key = (f"raw/{exported_name}/TEST/{exported_name}-{report_id}/"
           f"{exported_name}-raw/junit.xml")
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys.extend(o["Key"] for o in page.get("Contents", []))
    assert keys == [key], f"bucket holds {sorted(keys)!r}; expected the S3 group's file {key!r} alone"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body == junit, f"exported raw file holds {body!r}, expected the bytes the build wrote"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
