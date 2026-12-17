"""describe-test-cases-filter-naming-two-statuses-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-test-cases-filter-naming-two-statuses-rejected"
GROUP = "reports"
SERVICES = ["codebuild"]

_LABEL = "codebuild-test-case-status-filter"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_ASSUME_REFUSED = (
    "CodeBuild is not authorized to perform: sts:AssumeRole on service role. Please verify that: "
    "1) The provided service role exists, 2) The role name is case-sensitive and matches exactly, "
    "and 3) The role has the necessary trust policy configured."
)
# Two passing, one failing and one skipped case, so each status filter selects a distinct subset.
_JUNIT = (
    '<testsuites><testsuite name="filtered" tests="4" failures="1" skipped="1">'
    '<testcase classname="pkg.Filter" name="passes_one" time="0.01"/>'
    '<testcase classname="pkg.Filter" name="passes_two" time="0.01"/>'
    '<testcase classname="pkg.Filter" name="fails_one" time="0.01">'
    '<failure message="expected failure">boom</failure></testcase>'
    '<testcase classname="pkg.Filter" name="skips_one" time="0.01"><skipped/></testcase>'
    "</testsuite></testsuites>"
)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is a failure of the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _build_role(ctx, report_group_arn: str) -> str:
    """A role CodeBuild may assume, allowed only to write reports into ``report_group_arn``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cb-filter-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="reports-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                       "codebuild:BatchPutTestCases"],
            "Resource": report_group_arn}]}))
    # fixed-wait: IAM exposes no signal that a new inline policy is in force for the build.
    time.sleep(10)
    return arn


def _make_project(ctx, cb, role_arn: str, buildspec: str) -> str:
    name = ctx.unique_name("sim2real-cb-filter-")
    spec = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "NO_ARTIFACTS"},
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


def _cases(cb, report_arn: str, **filt) -> list:
    out, token = [], None
    while True:
        page = cb.describe_test_cases(reportArn=report_arn,
                                      **({"filter": filt} if filt else {}),
                                      **({"nextToken": token} if token else {}))
        out.extend(page["testCases"])
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DescribeTestCases status filter returns exactly the ingested cases in that one status,
    and a filter naming two statuses at once is refused with InvalidInputException.
    """
    cb = ctx.client("codebuild")
    group = cb.create_report_group(
        name=ctx.unique_name("sim2real-cb-filter-rg-"), type="TEST",
        exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": _LABEL}])["reportGroup"]
    ctx.on_cleanup(_gone(lambda: cb.delete_report_group(arn=group["arn"], deleteReports=True),
                         "ResourceNotFoundException"))

    buildspec = json.dumps({
        "version": 0.2,
        "phases": {"build": {"commands": [f"printf '%s' '{_JUNIT}' > results.xml"]}},
        "reports": {group["arn"]: {"files": ["results.xml"], "file-format": "JUNITXML"}},
    })
    project = _make_project(ctx, cb, _build_role(ctx, group["arn"]), buildspec)
    build = _run_build(ctx, cb, project)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build only writes a file, yet ended {build['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    report_arns = build.get("reportArns", [])
    assert len(report_arns) == 1, f"one report group was named, reports were {len(report_arns)}"
    report_arn = report_arns[0]

    every = {c["name"]: c["status"] for c in _cases(cb, report_arn)}
    assert every == {"passes_one": "SUCCEEDED", "passes_two": "SUCCEEDED",
                     "fails_one": "FAILED", "skips_one": "SKIPPED"}, (
        f"unfiltered read listed {every!r}"
    )
    for status in ("SUCCEEDED", "FAILED", "SKIPPED"):
        picked = sorted((c["name"], c["status"]) for c in _cases(cb, report_arn, status=status))
        wanted = sorted((n, s) for n, s in every.items() if s == status)
        assert picked == wanted, f"filter status={status!r} returned {picked!r}, wanted {wanted!r}"
    errored = _cases(cb, report_arn, status="ERROR")
    assert errored == [], f"no case errored, yet status=ERROR returned {errored!r}"

    two = "FAILED,SKIPPED"
    got = _refusal(lambda: cb.describe_test_cases(reportArn=report_arn, filter={"status": two}))
    assert got == ("InvalidInputException", f"Invalid test case filter status type: {two}"), (
        f"a filter naming two statuses gave {got!r}"
    )
    after = {c["name"]: c["status"] for c in _cases(cb, report_arn)}
    assert after == every, f"the refused read changed the report's cases to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
