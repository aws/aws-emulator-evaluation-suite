"""codebuild-report-export-rejected-without-service-role-s3-write-on-the-group-path."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-report-export-rejected-without-service-role-s3-write-on-the-group-path"
GROUP = "test-reports"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-report-export-denied"
_POLICY = "report-writer"


def _guarded(fn, *missing):
    """Teardown wrapper: only the resource's not-found codes are swallowed."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _purge_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        held = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if held:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": held})
    s3.delete_bucket(Bucket=bucket)


def _purge_role(iam, role):
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _grant(iam, role, ctx, bucket, stem, prefixes):
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow",
             "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                        "codebuild:BatchPutTestCases"],
             "Resource": f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report-group/{stem}*"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": [f"arn:aws:s3:::{bucket}/{p}/*" for p in prefixes]}]}))


def _keys_under(s3, bucket, prefix):
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return sorted(out)


def _completed(cb, build_id, budget_s):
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


def _retire(cb, build_id):
    """Stop the build if it runs, then wait until it ends so nothing it uses is deleted first."""
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("InvalidInputException", "ResourceNotFoundException"):
            raise
    _completed(cb, build_id, 240)


def _build(ctx, cb, project):
    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _retire(cb, build_id))
    left = ctx.time_left()
    return _completed(cb, build_id, 480 if left is None else max(30.0, min(480.0, left - 150)))


def _denial(s3, bucket, build):
    """The build ran its commands, then failed its upload with a status code and wrote nothing
    on the withheld path; returns that code."""
    upload = [p for p in build["phases"] if p["phaseType"] == "UPLOAD_ARTIFACTS"]
    assert len(upload) == 1 and upload[0].get("phaseStatus") == "FAILED", (
        f"UPLOAD_ARTIFACTS was {upload!r}; expected it FAILED on the withheld export")
    codes = [c.get("statusCode") for c in upload[0].get("contexts", [])]
    assert len(codes) == 1 and isinstance(codes[0], str) and codes[0], (
        f"UPLOAD_ARTIFACTS contexts carried codes {codes!r}; expected one non-empty code")
    ran = [(p["phaseType"], p.get("phaseStatus")) for p in build["phases"]
           if p["phaseType"] in ("BUILD", "POST_BUILD")]
    assert ran == [("BUILD", "SUCCEEDED"), ("POST_BUILD", "SUCCEEDED")], (
        f"the commands themselves did not succeed: {ran!r}")
    assert build["buildStatus"] == upload[0]["phaseStatus"], (
        f"build ended {build['buildStatus']!r} while its upload phase ended "
        f"{upload[0]['phaseStatus']!r}")
    stray = _keys_under(s3, bucket, "withheld/")
    assert stray == [], f"objects landed on the withheld path: {stray!r}"
    return codes[0]


def _report_of(cb, group_arn, build_id, budget_s=240.0):
    """The group's report for ``build_id`` once it has left GENERATING."""
    suffix = build_id.rsplit(":", 1)[1]
    deadline = time.monotonic() + budget_s
    while True:
        arns = [a for a in cb.list_reports_for_report_group(reportGroupArn=group_arn)
                .get("reports", []) if a.endswith(f":{suffix}")]
        found = cb.batch_get_reports(reportArns=arns)["reports"] if arns else []
        if found and found[0]["status"] != "GENERATING":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled report for the build after {budget_s:.0f}s: {found!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Raw report files reach S3 with the project's service role: a group whose path the role may
    not write fails the build's upload and leaves that path empty while its report still records
    the test cases, a granted twin group exports, and granting the path makes the rebuild export.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/test-permissions.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbdeny-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the default bucket Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_guarded(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL}]})

    stem = ctx.unique_name("sim2real-xsvc-cbdeny-rg-")
    role = ctx.unique_name("sim2real-xsvc-cbdeny-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _purge_role(iam, role), "NoSuchEntity"))
    _grant(iam, role, ctx, bucket, stem, ["granted"])

    groups = {}
    for path in ("granted", "withheld"):
        group = cb.create_report_group(
            name=f"{stem}-{path}", type="TEST",
            exportConfig={"exportConfigType": "S3",
                          "s3Destination": {"bucket": bucket, "path": path}},
            tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]
        ctx.on_cleanup(_guarded(
            lambda a=group["arn"]: cb.delete_report_group(arn=a, deleteReports=True),
            "ResourceNotFoundException"))
        groups[path] = group

    case = ctx.unique_name("export-case-")
    junit = ('<?xml version="1.0"?><testsuites><testsuite name="perm" tests="1">'
             f'<testcase classname="perm" name="{case}"/></testsuite></testsuites>')
    spec = {"version": 0.2,
            "phases": {"build": {"commands": ["mkdir -p junit",
                                              f"printf '%s' '{junit}' > junit/result.xml"]}},
            "reports": {g["arn"]: {"files": ["result.xml"], "base-directory": "junit",
                                   "file-format": "JUNITXML"} for g in groups.values()}}
    project = ctx.unique_name("sim2real-xsvc-cbdeny-proj-")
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
            # CodeBuild refuses a role it cannot assume yet; trust propagation is brief.
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"] \
                    or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)
    ctx.on_cleanup(_guarded(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    denied = _build(ctx, cb, project)
    code = _denial(s3, bucket, denied)
    granted_keys = _keys_under(s3, bucket, "granted/")
    assert len(granted_keys) == 1 and granted_keys[0].endswith("/result.xml"), (
        f"the granted twin group exported {granted_keys!r}")
    blocked = _report_of(cb, groups["withheld"]["arn"], denied["id"])
    cases = cb.describe_test_cases(reportArn=blocked["arn"])["testCases"]
    assert [c["name"] for c in cases] == [case], (
        f"the withheld group's report still records its cases; got {cases!r}")

    _grant(iam, role, ctx, bucket, stem, ["granted", "withheld"])
    # IAM applies a changed inline policy eventually and exposes no propagation state, so up to
    # three builds are allowed for it to reach CodeBuild; a build that still runs under the old
    # policy must show exactly the denial seen before the grant, else it fails here.
    for attempt in range(3):
        fixed = _build(ctx, cb, project)
        if fixed["buildStatus"] == "SUCCEEDED" or attempt == 2:
            break
        again = _denial(s3, bucket, fixed)
        assert again == code, (
            f"a build under the old policy failed its upload with {again!r}, not {code!r}")
    assert fixed["buildStatus"] == "SUCCEEDED", (
        f"with write on both paths the build ended {fixed['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in fixed['phases']]!r}")
    landed = _report_of(cb, groups["withheld"]["arn"], fixed["id"])
    name = groups["withheld"]["name"]
    report_id = landed["arn"].rsplit(":", 1)[1]
    key = f"withheld/{name}/TEST/{name}-{report_id}/{name}-raw/result.xml"
    after = _keys_under(s3, bucket, "withheld/")
    assert after == [key], f"after the grant the withheld path holds {after!r}, expected {key!r}"
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
    assert body == junit, f"exported file holds {body!r}, expected what the build wrote"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
