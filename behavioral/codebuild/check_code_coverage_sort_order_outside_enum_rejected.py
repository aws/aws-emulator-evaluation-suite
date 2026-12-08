"""code-coverage-sort-order-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'code-coverage-sort-order-outside-enum-rejected'
GROUP = 'code-coverage'
SERVICES = ['codebuild']

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

# Two source files: one with three of four statements covered, one with one of four.
_CLOVER = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<coverage generated="1700000000" clover="4.4.1">'
    '<project timestamp="1700000000">'
    '<metrics statements="8" coveredstatements="4" conditionals="0" coveredconditionals="0"'
    ' methods="0" coveredmethods="0" elements="8" coveredelements="4" loc="8" ncloc="8"'
    ' packages="1" files="2" classes="0"/>'
    '<package name="src">'
    '<metrics statements="8" coveredstatements="4" conditionals="0" coveredconditionals="0"'
    ' methods="0" coveredmethods="0" elements="8" coveredelements="4"/>'
    '<file name="src/mostly.py" path="src/mostly.py">'
    '<metrics statements="4" coveredstatements="3" conditionals="0" coveredconditionals="0"'
    ' methods="0" coveredmethods="0" elements="4" coveredelements="3" loc="4" ncloc="4"/>'
    '<line num="1" count="2" type="stmt"/><line num="2" count="1" type="stmt"/>'
    '<line num="3" count="1" type="stmt"/><line num="4" count="0" type="stmt"/>'
    '</file>'
    '<file name="src/barely.py" path="src/barely.py">'
    '<metrics statements="4" coveredstatements="1" conditionals="0" coveredconditionals="0"'
    ' methods="0" coveredmethods="0" elements="4" coveredelements="1" loc="4" ncloc="4"/>'
    '<line num="1" count="1" type="stmt"/><line num="2" count="0" type="stmt"/>'
    '<line num="3" count="0" type="stmt"/><line num="4" count="0" type="stmt"/>'
    '</file>'
    '</package>'
    '</project>'
    '</coverage>'
)


def _teardown(undo, *not_found: str):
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
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 20))


def _make_role(iam, name: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]
    return role["Arn"]


def _grant_reports(iam, role: str, report_group_arn: str) -> None:
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                                  "codebuild:BatchPutCodeCoverages"],
                       "Resource": report_group_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="coverage-upload", PolicyDocument=json.dumps(doc))


def _create_project(cb, name: str, role_arn: str, buildspec: str) -> None:
    # A role created moments ago may not yet be assumable by CodeBuild.
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                             "image": _IMAGE, "privilegedMode": False},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _stop_and_wait(cb, ctx, build_id: str) -> None:
    """Stop the build if it still runs, then wait until it reaches a terminal state."""
    build = cb.batch_get_builds(ids=[build_id])["builds"]
    if build and not build[0]["buildComplete"]:
        cb.stop_build(id=build_id)
    deadline = time.monotonic() + _budget(ctx, 120)
    while time.monotonic() < deadline:
        build = cb.batch_get_builds(ids=[build_id])["builds"]
        if not build or build[0]["buildComplete"]:
            return
        time.sleep(2)
    raise AssertionError(f"build {build_id} did not reach a terminal state before cleanup ran out")


def _wait_build(cb, ctx, build_id: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 600)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} when the wait ran out")
        time.sleep(2)


def _wait_report(cb, ctx, report_arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 120)
    while True:
        found = cb.batch_get_reports(reportArns=[report_arn])["reports"]
        if found and found[0]["status"] != "GENERATING":
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"report never left GENERATING: {found!r}")
        time.sleep(2)


def _ordered(cb, report_arn: str, order: str) -> list:
    """File paths and percentages in the order a sorted read returns them."""
    out = []
    for page in cb.get_paginator("describe_code_coverages").paginate(
        reportArn=report_arn, sortBy="LINE_COVERAGE_PERCENTAGE", sortOrder=order
    ):
        out.extend((item["filePath"], item["lineCoveragePercentage"]) for item in page["codeCoverages"])
    return out


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Coverage lines of a real build's report sort by line percentage in either documented order,
    and a sortOrder outside ASCENDING and DESCENDING is refused rather than ignored.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_DescribeCodeCoverages.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-cbcovsort-")

    group_arn = cb.create_report_group(
        name=name, type="CODE_COVERAGE", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))
    assert group_arn == f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report-group/{name}", (
        f"report group ARN has an unexpected form: {group_arn!r}"
    )

    role_arn = _make_role(iam, name)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _grant_reports(iam, name, group_arn)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="coverage-upload"),
                             "NoSuchEntity"))

    buildspec = json.dumps({
        "version": "0.2",
        "phases": {"build": {"commands": [
            "mkdir -p cov",
            "printf '%s' '" + _CLOVER + "' > cov/clover.xml",
            "test -s cov/clover.xml",
        ]}},
        "reports": {group_arn: {"files": ["clover.xml"], "base-directory": "cov",
                                "file-format": "CLOVERXML"}},
    })
    _create_project(cb, name, role_arn, buildspec)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=name)["build"]["id"]
    assert build_id.startswith(f"{name}:"), f"build id has an unexpected form: {build_id!r}"
    ctx.on_cleanup(_teardown(lambda: cb.batch_delete_builds(ids=[build_id])))
    ctx.on_cleanup(lambda: _stop_and_wait(cb, ctx, build_id))

    build = _wait_build(cb, ctx, build_id)
    assert build["buildStatus"] == "SUCCEEDED", f"build ended {build['buildStatus']!r}: {build.get('phases')!r}"
    report_arns = build.get("reportArns", [])
    assert len(report_arns) == 1, f"expected one report from the build, got {report_arns!r}"
    report_arn = report_arns[0]
    assert report_arn.startswith(f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report/{name}:"), (
        f"report ARN has an unexpected form: {report_arn!r}"
    )
    report = _wait_report(cb, ctx, report_arn)
    assert report["type"] == "CODE_COVERAGE", f"report type was {report['type']!r}"

    ascending = _ordered(cb, report_arn, "ASCENDING")
    assert ascending == [("src/barely.py", 25.0), ("src/mostly.py", 75.0)], (
        f"ascending line coverage came back as {ascending!r}"
    )
    descending = _ordered(cb, report_arn, "DESCENDING")
    assert descending == [("src/mostly.py", 75.0), ("src/barely.py", 25.0)], (
        f"descending line coverage came back as {descending!r}"
    )

    got = _refusal(lambda: cb.describe_code_coverages(
        reportArn=report_arn, sortBy="LINE_COVERAGE_PERCENTAGE", sortOrder="UPWARD"
    ))
    assert got == (
        "InvalidInputException",
        "1 validation error detected: Value 'UPWARD' at 'sortOrder' failed to satisfy constraint: "
        "Member must satisfy enum value set: [DESCENDING, ASCENDING]",
    ), (
        f"sortOrder UPWARD was refused as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
