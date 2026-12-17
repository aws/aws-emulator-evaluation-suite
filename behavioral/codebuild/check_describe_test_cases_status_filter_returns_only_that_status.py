"""describe-test-cases-status-filter-returns-only-that-status."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-test-cases-status-filter-returns-only-that-status"
GROUP = "reports"
SERVICES = ["codebuild"]

_TAG = "test-case-filter"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
# One JUnit case per status; each name holds a keyword no other name or class holds.
_CASES = {
    "kiwi_ok": "SUCCEEDED",
    "plum_ok": "SUCCEEDED",
    "fig_broken": "FAILED",
    "lime_ignored": "SKIPPED",
    "date_crashed": "ERROR",
}
_BODIES = {
    "SUCCEEDED": "",
    "FAILED": '<failure message="value mismatch">expected 1 got 2</failure>',
    "SKIPPED": "<skipped/>",
    "ERROR": '<error message="boom">raised</error>',
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _junit() -> str:
    cases = "".join(
        f'<testcase classname="shop.cart" name="{name}" time="0.01">{_BODIES[status]}</testcase>'
        for name, status in _CASES.items()
    )
    return (f'<?xml version="1.0" encoding="UTF-8"?><testsuites><testsuite name="cart" '
            f'tests="{len(_CASES)}">{cases}</testsuite></testsuites>')


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, group_arn) -> str:
    """A CodeBuild role allowed to write reports into ``group_arn`` and nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cbtcf-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="report-writer", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": group_arn, "Action": [
            "codebuild:CreateReport", "codebuild:UpdateReport", "codebuild:BatchPutTestCases"]}],
    }))
    return arn


def _create_once_role_trusted(cb, args):
    """CreateProject, waiting out a new role's trust propagation with a bounded retry."""
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; this retry is the wait.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _cap(ctx, wanted: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _stop_and_settle(cb, build_id):
    """Stop the build if it still runs, then wait until it is complete."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0]["buildComplete"]:
        cb.stop_build(id=build_id)
    _until(lambda: cb.batch_get_builds(ids=[build_id])["builds"][0],
           lambda b: b["buildComplete"], 120, "stopped build completion")


def _cases(cb, report_arn, **filt) -> list[tuple[str, str]]:
    """Every (name, status) DescribeTestCases returns for ``report_arn`` under ``filt``."""
    out, token = [], None
    while True:
        args = {"reportArn": report_arn, **({"filter": filt} if filt else {})}
        if token:
            args["nextToken"] = token
        page = cb.describe_test_cases(**args)
        out.extend((c["name"], c["status"]) for c in page["testCases"])
        token = page.get("nextToken")
        if not token:
            return sorted(out)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeTestCases with a status filter returns exactly the build's cases of that status,
    and a keyword narrows them further, matching all filter properties at once.
    """
    cb = ctx.client("codebuild")
    group = ctx.unique_name("sim2real-cbtcf-rg-")
    group_arn = cb.create_report_group(
        name=group, type="TEST", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": _TAG}],
    )["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:codebuild:{ctx.region}:{ctx.account}:report-group/{re.escape(group)}",
        group_arn,
    ), "CreateReportGroup returned an ARN that is not report-group/<name> in this account"
    role_arn = _service_role(ctx, group_arn)

    project = ctx.unique_name("sim2real-cbtcf-proj-")
    buildspec = json.dumps({
        "version": "0.2",
        "phases": {"build": {"commands": [
            "mkdir -p junit",
            f"printf '%s' '{_junit()}' > junit/results.xml",
        ]}},
        "reports": {group_arn: {"files": ["results.xml"], "base-directory": "junit",
                                "file-format": "JUNITXML"}},
    })
    _create_once_role_trusted(cb, {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(cb, build_id))
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", build_id), (
        "StartBuild returned a build id that is not '<project>:<uuid>'"
    )
    build = _until(lambda: cb.batch_get_builds(ids=[build_id])["builds"][0],
                   lambda b: b["buildComplete"], _cap(ctx, 600), "build completion")
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the report-writing build ended {build['buildStatus']!r}; phases "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    reports = build.get("reportArns", [])
    assert len(reports) == 1, f"the build produced {len(reports)} reports, expected 1"
    report_arn = reports[0]
    assert re.fullmatch(
        rf"arn:[^:]+:codebuild:{ctx.region}:{ctx.account}"
        rf":report/{re.escape(group)}:[0-9a-f-]{{36}}",
        report_arn,
    ), "the build's report ARN is not 'report/<group>:<uuid>' in this account and Region"

    everything = sorted(_CASES.items())
    got_all = _until(lambda: _cases(cb, report_arn), lambda v: len(v) == len(_CASES),
                     _cap(ctx, 120), "every test case readable")
    assert got_all == everything, f"unfiltered cases {got_all!r}, expected {everything!r}"

    for status in ("SUCCEEDED", "FAILED", "SKIPPED", "ERROR"):
        want = sorted((n, s) for n, s in _CASES.items() if s == status)
        got = _cases(cb, report_arn, status=status)
        assert got == want, f"filter status={status!r} returned {got!r}, expected {want!r}"

    unknown = _cases(cb, report_arn, status="UNKNOWN")
    assert unknown == [], f"filter status='UNKNOWN' returned {unknown!r}, expected no cases"

    by_keyword = _cases(cb, report_arn, keyword="plum")
    assert by_keyword == [("plum_ok", "SUCCEEDED")], f"keyword 'plum' returned {by_keyword!r}"

    both = _cases(cb, report_arn, status="SUCCEEDED", keyword="kiwi")
    assert both == [("kiwi_ok", "SUCCEEDED")], f"status+keyword 'kiwi' returned {both!r}"

    disjoint = _cases(cb, report_arn, status="FAILED", keyword="kiwi")
    assert disjoint == [], (
        f"status FAILED with keyword 'kiwi' returned {disjoint!r}; no case meets both"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
