"""build-report-arns-name-one-report-per-group."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-report-arns-name-one-report-per-group"
GROUP = "reports"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _junit(case: str) -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?><testsuites><testsuite name="suite" tests="1">'
            f'<testcase classname="unit" name="{case}"/></testsuite></testsuites>')


def _spec(groups: dict[str, str]) -> str:
    """A buildspec writing one JUnit file per entry of ``groups`` (report group ARN -> case)."""
    commands = ["mkdir -p out"]
    reports = {}
    for index, (arn, case) in enumerate(sorted(groups.items())):
        commands.append(f"printf '%s' '{_junit(case)}' > out/r{index}.xml")
        reports[arn] = {"files": [f"r{index}.xml"], "base-directory": "out",
                        "file-format": "JUNITXML"}
    spec = {"version": 0.2, "phases": {"build": {"commands": commands}}}
    if reports:
        spec["reports"] = reports
    return json.dumps(spec)


def _drop(undo, *gone: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _role(ctx, iam, group_arns: list[str]) -> str:
    """A build role that may write test reports into ``group_arns`` and nothing else."""
    name = ctx.unique_name("sim2real-cb-rpt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Resource": group_arns,
        "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                   "codebuild:BatchPutTestCases"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="reports", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_drop(lambda: iam.delete_role_policy(RoleName=name, PolicyName="reports"),
                         "NoSuchEntity"))
    return arn


def _finish(cb, build_id: str) -> dict:
    """Poll the build until it reaches a terminal status."""
    deadline = time.monotonic() + 600
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after 600 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _settle(cb, build_id: str) -> None:
    """Cleanup: stop the build if it still runs, wait for it to end, then delete it."""
    build = cb.batch_get_builds(ids=[build_id])["builds"][0]
    if build["buildStatus"] not in _TERMINAL:
        cb.stop_build(id=build_id)
        _finish(cb, build_id)
    gone = cb.batch_delete_builds(ids=[build_id])
    assert not gone.get("buildsNotDeleted"), f"build not deleted: {gone['buildsNotDeleted']!r}"


def _group_reports(cb, group_arn: str) -> list[str]:
    pages = cb.get_paginator("list_reports_for_report_group").paginate(reportGroupArn=group_arn)
    return [arn for page in pages for arn in page["reports"]]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A build that reports into two report groups lists exactly one report ARN per group in
    reportArns, each report naming the build as its execution; a build with no reports lists none.
    """
    cb = ctx.client("codebuild")
    group_arns = {}
    for label in ("left", "right"):
        name = ctx.unique_name(f"sim2real-cb-rpt-{label}-")
        arn = cb.create_report_group(name=name, type="TEST",
                                     exportConfig={"exportConfigType": "NO_EXPORT"},
                                     tags=[{"key": "sim2real", "value": CHECK}])["reportGroup"]["arn"]
        ctx.on_cleanup(_drop(lambda a=arn: cb.delete_report_group(arn=a, deleteReports=True),
                             "ResourceNotFoundException"))
        assert re.fullmatch(
            rf"arn:[^:]+:codebuild:{re.escape(ctx.region)}:{ctx.account}:report-group/"
            rf"{re.escape(name)}", arn), f"report group ARN has an unexpected form: {arn!r}"
        group_arns[label] = (name, arn)

    cases = {"left": "alpha", "right": "beta"}
    role_arn = _role(ctx, ctx.client("iam"), [arn for _, arn in group_arns.values()])
    project = ctx.unique_name("sim2real-cb-rpt-proj-")
    spec = _spec({arn: cases[label] for label, (_, arn) in group_arns.items()})
    # A fresh role becomes assumable by CodeBuild on its own clock; only that refusal retries.
    for attempt in range(10):
        try:
            cb.create_project(
                name=project, source={"type": "NO_SOURCE", "buildspec": spec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL"},
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"}},
                serviceRole=role_arn, tags=[{"key": "sim2real", "value": CHECK}])
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and attempt < 9):
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_drop(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    reporting_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _settle(cb, reporting_id))
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", reporting_id), (
        f"build id has an unexpected form: {reporting_id!r}")
    quiet_id = cb.start_build(projectName=project, buildspecOverride=_spec({}))["build"]["id"]
    ctx.on_cleanup(lambda: _settle(cb, quiet_id))
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", quiet_id), (
        f"build id has an unexpected form: {quiet_id!r}")

    reporting = _finish(cb, reporting_id)
    quiet = _finish(cb, quiet_id)
    assert (reporting["buildStatus"], quiet["buildStatus"]) == ("SUCCEEDED", "SUCCEEDED"), (
        f"builds ended {reporting['buildStatus']!r} and {quiet['buildStatus']!r}")

    listed = sorted(reporting.get("reportArns", []))
    assert len(listed) == 2, f"the reporting build lists {len(listed)} report ARN(s): {listed!r}"
    partition = group_arns["left"][1].split(":")[1]
    for label, (name, group_arn) in group_arns.items():
        prefix = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:report/{name}:"
        mine = [arn for arn in listed if arn.startswith(prefix)]
        assert len(mine) == 1 and len(mine[0]) > len(prefix), (
            f"reportArns holds {len(mine)} report(s) of group {label!r}: {listed!r}")
        held = _group_reports(cb, group_arn)
        assert held == mine, f"group {label!r} holds {held!r}, the build lists {mine!r}"
        report = cb.batch_get_reports(reportArns=mine)["reports"][0]
        assert (report["executionId"], report["reportGroupArn"]) == (reporting["arn"], group_arn), (
            f"report of group {label!r} names execution and group "
            f"{(report['executionId'], report['reportGroupArn'])!r}")
        names = [c["name"] for c in cb.describe_test_cases(reportArn=mine[0])["testCases"]]
        assert names == [cases[label]], f"report of group {label!r} holds test cases {names!r}"

    assert quiet.get("reportArns", []) == [], (
        f"a build with no reports section lists report ARNs {quiet['reportArns']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
