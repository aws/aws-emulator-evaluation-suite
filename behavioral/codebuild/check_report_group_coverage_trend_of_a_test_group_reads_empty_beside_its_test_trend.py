"""report-group-coverage-trend-of-a-test-group-reads-empty-beside-its-test-trend."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-group-coverage-trend-of-a-test-group-reads-empty-beside-its-test-trend"
GROUP = "reports"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _suite_xml(cases: list[str]) -> str:
    """A JUnit document with one passing case per name."""
    body = "".join(f'<testcase classname="ledger" name="{c}" time="0.02"/>' for c in cases)
    return (f'<?xml version="1.0" encoding="UTF-8"?><testsuites>'
            f'<testsuite name="ledger" tests="{len(cases)}" failures="0">{body}</testsuite>'
            f"</testsuites>")


def _spec(group_arn: str, cases: list[str]) -> str:
    """An inline buildspec whose build phase writes the JUnit file the report group ingests."""
    return json.dumps({
        "version": 0.2,
        "phases": {"build": {"commands": [
            "mkdir -p results",
            f"printf '%s\\n' '{_suite_xml(cases)}' > results/ledger.xml",
            "test -s results/ledger.xml",
        ]}},
        "reports": {group_arn: {
            "files": ["ledger.xml"], "base-directory": "results", "file-format": "JUNITXML",
        }},
    })


def _service_role(ctx, iam, group_arn: str) -> str:
    """A role CodeBuild assumes, allowed only to publish test reports into ``group_arn``."""
    role = ctx.unique_name("sim2real-cbcov-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                   "codebuild:BatchPutTestCases"],
        "Resource": group_arn,
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="publish-reports",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="publish-reports"),
        "NoSuchEntity"))
    return arn


def _make_project(cb, name: str, role_arn: str, group_arn: str) -> None:
    """CreateProject, retried with backoff while CodeBuild cannot yet assume the new role."""
    for attempt in range(9):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _spec(group_arn, ["opens"])},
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
            time.sleep(min(2.0 * 1.6 ** attempt, 20.0))
    raise AssertionError("CodeBuild never accepted the new service role")


def _finish(ctx, cb, build_id: str, _budget_s: float = 600.0) -> dict:
    """Read the build until its status is terminal, within the budget the check has left."""
    deadline = time.monotonic() + min(_budget_s, max((ctx.time_left() or 900.0) - 90, 0))
    pause = 1.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] != "IN_PROGRESS":
            return build
        assert time.monotonic() < deadline, (
            f"build still IN_PROGRESS at phase {build.get('currentPhase')!r} when the budget ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _halt(cb, build_id: str, _budget_s: float = 150.0) -> None:
    """Stop the build if it still runs and wait until it is terminal, so the role outlives it."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    deadline = time.monotonic() + _budget_s
    pause = 1.0
    while cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed IN_PROGRESS {_budget_s}s after StopBuild")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _report_of(ctx, cb, group_arn: str, build_arn: str, _budget_s: float = 180.0) -> dict:
    """The group's report that ``build_arn`` produced, once it has left INCOMPLETE/GENERATING."""
    deadline = time.monotonic() + min(_budget_s, max((ctx.time_left() or 900.0) - 60, 0))
    pause = 1.0
    while True:
        arns = [a for page in cb.get_paginator("list_reports_for_report_group").paginate(
            reportGroupArn=group_arn) for a in page["reports"]]
        mine = [r for r in (cb.batch_get_reports(reportArns=arns)["reports"] if arns else [])
                if r.get("executionId") == build_arn]
        if mine and mine[0]["status"] not in ("GENERATING", "INCOMPLETE"):
            return mine[0]
        assert time.monotonic() < deadline, (
            f"no settled report for the build yet; it shows {[r['status'] for r in mine]!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _run_build(ctx, cb, project: str, group_arn: str, cases: list[str]) -> dict:
    """Run one build with its own buildspec and return its settled test report."""
    build = cb.start_build(projectName=project, buildspecOverride=_spec(group_arn, cases))["build"]
    ctx.on_cleanup(lambda bid=build["id"]: _halt(cb, bid))
    done = _finish(ctx, cb, build["id"])
    assert done["buildStatus"] == "SUCCEEDED", (
        f"build writing {len(cases)} case(s) ended {done['buildStatus']!r}")
    report = _report_of(ctx, cb, group_arn, done["arn"])
    assert (report["status"], report["testSummary"]["total"]) == ("SUCCEEDED", len(cases)), (
        f"report for {len(cases)} case(s) is {report['status']!r} with "
        f"total {report['testSummary']['total']!r}")
    return report


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A code coverage trend field over a TEST report group holding a report accumulates nothing:
    no raw data and blank stats, while that group's TOTAL test trend lists the report.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_GetReportGroupTrend.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-cbcov-rg-")
    group_arn = cb.create_report_group(
        name=group, type="TEST", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))
    role_arn = _service_role(ctx, iam, group_arn)
    project = ctx.unique_name("sim2real-cbcov-prj-")
    _make_project(cb, project, role_arn, group_arn)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))
    report = _run_build(ctx, cb, project, group_arn, ["opens", "posts"])

    deadline = time.monotonic() + min(120.0, max((ctx.time_left() or 900.0) - 45, 0))
    while True:
        total = cb.get_report_group_trend(reportGroupArn=group_arn, trendField="TOTAL")
        if total.get("rawData"):
            break
        assert time.monotonic() < deadline, "the TOTAL trend never listed the group's report"
        time.sleep(2)
    assert [(p["reportArn"] == report["arn"], p["data"]) for p in total["rawData"]] == [
        (True, "2")], f"TOTAL trend returned {total['rawData']!r}; expected the 2-case report"

    coverage = cb.get_report_group_trend(reportGroupArn=group_arn, trendField="LINE_COVERAGE")
    assert coverage.get("rawData") == [], (
        f"LINE_COVERAGE over a TEST group returned {len(coverage.get('rawData', []))} point(s): "
        f"{coverage.get('rawData')!r}")
    assert coverage.get("stats") == {"average": "", "max": "", "min": ""}, (
        f"LINE_COVERAGE stats over a TEST group were {coverage.get('stats')!r}; expected blanks")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
