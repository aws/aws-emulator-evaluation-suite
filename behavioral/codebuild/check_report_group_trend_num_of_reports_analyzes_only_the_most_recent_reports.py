"""report-group-trend-num-of-reports-analyzes-only-the-most-recent-reports."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "report-group-trend-num-of-reports-analyzes-only-the-most-recent-reports"
GROUP = "test-reports"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_LABEL = "codebuild-trend-recency"
_ALL_PASS = ('<testsuite name="older" tests="1" failures="0">'
             '<testcase classname="suite" name="first"/></testsuite>')
_HALF_PASS = ('<testsuite name="newer" tests="2" failures="1">'
              '<testcase classname="suite" name="first"/>'
              '<testcase classname="suite" name="second"><failure message="no">expected</failure>'
              '</testcase></testsuite>')


def _spec(group_arn, xml):
    """A buildspec (JSON is YAML) that writes ``xml`` as the JUnit result of the report group."""
    return json.dumps({
        "version": 0.2,
        "phases": {"build": {"commands": [
            "mkdir -p junit",
            f"printf '%s' '{xml}' > junit/result.xml",
        ]}},
        "reports": {group_arn: {"files": ["result.xml"], "base-directory": "junit",
                                "file-format": "JUNITXML"}},
    })


def _guarded(undo, *codes):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _budget_s(ctx, cap):
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 60))


def _open_project(cb, args):
    """CreateProject, retried with backoff only while the new role is not yet assumable."""
    nap = 2.0
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            time.sleep(nap)
            nap = min(nap * 2, 10.0)
    raise AssertionError("unreachable")


def _until(ctx, read, done, what, cap=600.0):
    """Re-read until ``done(value)``; raises naming ``what`` and the last value at the deadline."""
    nap = 2.0
    stop_at = time.monotonic() + _budget_s(ctx, cap)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop_at:
            raise AssertionError(f"{what} did not settle; last read {value!r}")
        time.sleep(nap)
        nap = min(nap * 1.5, 8.0)


def _build_view(cb, build_id):
    return cb.batch_get_builds(ids=[build_id])["builds"][0]


def _cancel(cb, ctx, build_id):
    def go():
        try:
            cb.stop_build(id=build_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
        _until(ctx, lambda: _build_view(cb, build_id)["buildStatus"], lambda s: s != "IN_PROGRESS",
               "the stopped build", cap=300.0)

    return go


def _run_build(cb, ctx, project, spec):
    """One build with ``spec``; returns the ARN of the single report it produced, once settled."""
    build_id = cb.start_build(projectName=project, buildspecOverride=spec)["build"]["id"]
    ctx.on_cleanup(_cancel(cb, ctx, build_id))
    build = _until(ctx, lambda: _build_view(cb, build_id), lambda b: b["buildStatus"] != "IN_PROGRESS",
                   "the reporting build")
    assert build["buildStatus"] == "SUCCEEDED", f"the reporting build ended {build['buildStatus']!r}"
    arns = build.get("reportArns", [])
    assert len(arns) == 1, f"the build produced {len(arns)} reports, expected one"
    _until(ctx, lambda: cb.batch_get_reports(reportArns=arns)["reports"][0]["status"],
           lambda s: s != "GENERATING", "the report status")
    return arns[0]


def _trend(cb, group_arn, field, count):
    got = cb.get_report_group_trend(reportGroupArn=group_arn, trendField=field, numOfReports=count)
    return {r["reportArn"]: float(r["data"]) for r in got["rawData"]}, {
        k: float(v) for k, v in got["stats"].items()}


@tags("axis:happy-path", "cap:c3", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetReportGroupTrend with numOfReports N analyzes the N most recent reports of the group:
    after a 100% report and a later 50% one, N=1 sees only the later report and N=2 both.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_GetReportGroupTrend.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    group_arn = cb.create_report_group(
        name=ctx.unique_name("sim2real-cbtrend-rg-"), type="TEST",
        exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]["arn"]
    ctx.on_cleanup(_guarded(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                            "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-cbtrend-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="reports", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["codebuild:CreateReport", "codebuild:UpdateReport", "codebuild:BatchPutTestCases"],
            "Resource": group_arn}]}))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=role, PolicyName="reports"),
                            "NoSuchEntity"))

    project = ctx.unique_name("sim2real-cbtrend-")
    _open_project(cb, {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": _spec(group_arn, _ALL_PASS)},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _LABEL}],
    })
    ctx.on_cleanup(_guarded(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    older = _run_build(cb, ctx, project, _spec(group_arn, _ALL_PASS))
    newer = _run_build(cb, ctx, project, _spec(group_arn, _HALF_PASS))
    assert older != newer, "the two builds reported into the same report"

    both, stats = _until(ctx, lambda: _trend(cb, group_arn, "PASS_RATE", 2),
                         lambda t: len(t[0]) == 2, "the two-report PASS_RATE trend", cap=120.0)
    assert both == {older: 100.0, newer: 50.0}, (
        f"numOfReports=2 PASS_RATE raw data is {sorted(both.values())!r} over "
        f"{len(both)} reports, expected the 100.0 report and the 50.0 report")
    # The average pools the analyzed test cases (2 passed of 3), not the two per-report rates.
    pooled = 100.0 * 2 / 3
    assert abs(stats["average"] - pooled) < 0.01, (
        f"numOfReports=2 average is {stats['average']!r}, expected {pooled:.2f} within 0.01")
    assert {k: stats[k] for k in ("max", "min")} == {"max": 100.0, "min": 50.0}, (
        f"numOfReports=2 stats are {stats!r}, expected max 100.0, min 50.0")

    latest, stats = _trend(cb, group_arn, "PASS_RATE", 1)
    assert list(latest) == [newer], (
        f"numOfReports=1 analyzed {len(latest)} report(s) with data {list(latest.values())!r}, "
        "expected only the most recent (50.0) report")
    assert latest[newer] == 50.0, f"the most recent report's PASS_RATE is {latest[newer]!r}"
    assert stats == {"average": 50.0, "max": 50.0, "min": 50.0}, f"numOfReports=1 stats are {stats!r}"

    totals, _ = _trend(cb, group_arn, "TOTAL", 1)
    assert totals == {newer: 2.0}, f"numOfReports=1 TOTAL raw data is {list(totals.values())!r}, expected [2.0]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
