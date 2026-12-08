"""report-group-delete-without-reports-flag-rejected-while-report-held."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-group-delete-without-reports-flag-rejected-while-report-held"
GROUP = "reports"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_JUNIT = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<testsuites><testsuite name="arith" tests="2" failures="0">'
    '<testcase classname="arith" name="adds" time="0.01"/>'
    '<testcase classname="arith" name="subtracts" time="0.02"/>'
    "</testsuite></testsuites>"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _build_role(ctx, iam, group_arn: str) -> str:
    """A CodeBuild service role allowed to write test reports into ``group_arn`` only."""
    name = ctx.unique_name("sim2real-behav-cbrpt-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codebuild.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                       "codebuild:BatchPutTestCases"],
            "Resource": group_arn,
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="reports", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="reports"), "NoSuchEntity"))
    return arn


def _create_project(cb, name: str, role_arn: str, group_arn: str) -> None:
    """Create the project, retrying while the new role is not yet assumable (IAM propagation)."""
    spec = {
        "version": 0.2,
        "phases": {"build": {"commands": [
            "mkdir -p out",
            f"printf '%s\\n' '{_JUNIT}' > out/junit.xml",
            "test -s out/junit.xml",
        ]}},
        "reports": {group_arn: {
            "files": ["junit.xml"], "base-directory": "out", "file-format": "JUNITXML",
        }},
    }
    for attempt in range(8):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": json.dumps(spec)},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the build role never became assumable by CodeBuild")


def _wait_build(ctx, cb, build_id: str, _budget_s: float = 600.0) -> dict:
    """Poll the build until it leaves IN_PROGRESS, backing off from 1 s, within the budget."""
    deadline = time.monotonic() + min(_budget_s, max(ctx.time_left() - 60, 0))
    delay = 1.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] != "IN_PROGRESS":
            return build
        assert time.monotonic() < deadline, f"build still {build['buildStatus']!r} at the deadline"
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _stop_build(cb, build_id: str, _budget_s: float = 120.0) -> None:
    """Stop the build if it is still running, then wait for a terminal status."""
    build = cb.batch_get_builds(ids=[build_id])["builds"][0]
    if build["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    deadline = time.monotonic() + _budget_s
    delay = 1.0
    while cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError("build did not reach a terminal status after StopBuild")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _group_reports(cb, group_arn: str) -> list[str]:
    pages = cb.get_paginator("list_reports_for_report_group").paginate(reportGroupArn=group_arn)
    return [arn for page in pages for arn in page["reports"]]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteReportGroup without deleteReports is refused while the group holds a build's report,
    leaving group and report intact; once DeleteReport removes it, the same call succeeds.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_DeleteReportGroup.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-behav-cbrg-")
    project = ctx.unique_name("sim2real-behav-cbrp-")

    group_arn = cb.create_report_group(
        name=group, type="TEST", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(
        lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
        "ResourceNotFoundException"))
    assert group_arn == f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report-group/{group}", (
        f"report group ARN has an unexpected shape: {group_arn!r}")

    role_arn = _build_role(ctx, iam, group_arn)
    _create_project(cb, project, role_arn, group_arn)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_build(cb, build_id))
    assert build_id.startswith(f"{project}:"), f"build id has an unexpected shape: {build_id!r}"
    build = _wait_build(ctx, cb, build_id)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}; phases {[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}")

    reports = _group_reports(cb, group_arn)
    assert len(reports) == 1, f"expected the build's one report in the group, got {len(reports)}"
    report_arn = reports[0]
    assert report_arn.startswith(f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report/{group}:"), (
        f"report ARN has an unexpected shape: {report_arn!r}")
    report = cb.batch_get_reports(reportArns=[report_arn])["reports"][0]
    assert (report["status"], report["testSummary"]["total"]) == ("SUCCEEDED", 2), (
        f"report status/total were {(report['status'], report['testSummary']['total'])!r}")

    code, message = _refusal(lambda: cb.delete_report_group(arn=group_arn, deleteReports=False))
    assert (code, message) == (
        "InvalidInputException", "Report group could only be deleted after its reports are deleted"), (
        f"refusal was {(code, message)!r}")

    kept = cb.batch_get_report_groups(reportGroupArns=[group_arn])
    assert [g["arn"] for g in kept["reportGroups"]] == [group_arn], (
        f"the refused delete changed the group: {kept!r}")
    cases = cb.describe_test_cases(reportArn=report_arn)["testCases"]
    assert sorted(c["name"] for c in cases) == ["adds", "subtracts"], (
        f"the refused delete changed the report's test cases: {sorted(c['name'] for c in cases)!r}")

    cb.delete_report(arn=report_arn)
    deadline = time.monotonic() + min(120.0, max(ctx.time_left() - 60, 0))
    delay = 0.5
    after = cb.batch_get_reports(reportArns=[report_arn])
    while after.get("reportsNotFound") != [report_arn] and time.monotonic() < deadline:
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
        after = cb.batch_get_reports(reportArns=[report_arn])
    assert after.get("reportsNotFound") == [report_arn] and after["reports"] == [], (
        f"the deleted report still reads back: {after!r}")

    cb.delete_report_group(arn=group_arn, deleteReports=False)
    gone = cb.batch_get_report_groups(reportGroupArns=[group_arn])
    assert gone.get("reportGroupsNotFound") == [group_arn], (
        f"the emptied group survived its delete: {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
