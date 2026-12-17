"""code-coverage-sort-by-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'code-coverage-sort-by-outside-enum-rejected'
GROUP = 'code-coverage'
SERVICES = ['codebuild']

_BUILD_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

# (file path, lines in the file, lines hit). Declared in an order that matches neither path order
# nor either coverage order, so each sort a reader could apply gives a different sequence.
_SOURCES = [
    ("pkg/mid.py", 4, 1),
    ("pkg/zulu.py", 3, 3),
    ("pkg/alpha.py", 4, 2),
]


def _cobertura_xml() -> str:
    valid = sum(n for _, n, _ in _SOURCES)
    covered = sum(h for _, _, h in _SOURCES)
    parts = [
        '<?xml version="1.0" ?>',
        f'<coverage line-rate="{covered / valid:.4f}" branch-rate="0" lines-covered="{covered}"'
        f' lines-valid="{valid}" branches-covered="0" branches-valid="0" complexity="0"'
        ' version="1" timestamp="1700000000">',
        '<packages><package name="pkg" line-rate="0" branch-rate="0" complexity="0"><classes>',
    ]
    for path, lines, hits in _SOURCES:
        stem = path.rsplit("/", 1)[1].split(".")[0]
        parts.append(f'<class name="{stem}" filename="{path}" line-rate="{hits / lines:.4f}"'
                     ' branch-rate="0" complexity="0"><methods/><lines>')
        for number in range(1, lines + 1):
            parts.append(f'<line number="{number}" hits="{1 if number <= hits else 0}"/>')
        parts.append('</lines></class>')
    parts.append('</classes></package></packages></coverage>')
    return "".join(parts)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) of the refusal; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted but should have been refused: {answer!r}")


def _remaining(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 30))


def _service_role(ctx, iam, name: str, group_arn: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                   "codebuild:BatchPutCodeCoverages"],
        "Resource": group_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="publish-coverage",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="publish-coverage"),
        "NoSuchEntity"))
    return arn


def _new_project(cb, name: str, role_arn: str, buildspec: str) -> None:
    # CreateProject refuses a role CodeBuild cannot assume yet; IAM exposes no readiness signal.
    pause = 2.0
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                             "image": _BUILD_IMAGE, "privilegedMode": False},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)


def _finished_build(cb, ctx, build_id: str, cap: float) -> dict:
    """The build once it is complete; raises if it is still running when ``cap`` runs out."""
    deadline = time.monotonic() + _remaining(ctx, cap)
    pause = 2.0
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} when its wait ran out")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _halt_then_delete(cb, ctx, build_id: str) -> None:
    build = cb.batch_get_builds(ids=[build_id])["builds"]
    if build and not build[0]["buildComplete"]:
        cb.stop_build(id=build_id)
        _finished_build(cb, ctx, build_id, 180)
    failed = cb.batch_delete_builds(ids=[build_id])["buildsNotDeleted"]
    if failed:
        raise AssertionError(f"build could not be deleted: {failed!r}")


def _settled_report(cb, ctx, report_arn: str) -> dict:
    deadline = time.monotonic() + _remaining(ctx, 180)
    pause = 2.0
    while True:
        reports = cb.batch_get_reports(reportArns=[report_arn])["reports"]
        if reports and reports[0]["status"] != "GENERATING":
            return reports[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"report was still generating when its wait ran out: {reports!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _coverage_by_path(cb, report_arn: str, order: str) -> list:
    rows = []
    for page in cb.get_paginator("describe_code_coverages").paginate(
        reportArn=report_arn, sortBy="FILE_PATH", sortOrder=order
    ):
        rows.extend((row["filePath"], row["lineCoveragePercentage"], row["linesCovered"],
                     row["linesMissed"]) for row in page["codeCoverages"])
    return rows


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A build's coverage report reads back sorted by file path in either order, with each
    file's line counts as written, and a sortBy outside FILE_PATH and LINE_COVERAGE_PERCENTAGE
    is refused on that same report rather than ignored.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_DescribeCodeCoverages.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/code-coverage-report.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-cbsortby-")

    group_arn = cb.create_report_group(
        name=name, type="CODE_COVERAGE", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": CHECK}],
    )["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))

    role_arn = _service_role(ctx, iam, name, group_arn)
    spec = json.dumps({
        "version": "0.2",
        "phases": {"build": {"commands": [
            "mkdir -p out",
            "printf '%s' '" + _cobertura_xml() + "' > out/cobertura.xml",
            "test -s out/cobertura.xml",
        ]}},
        "reports": {group_arn: {"files": ["cobertura.xml"], "base-directory": "out",
                                "file-format": "COBERTURAXML"}},
    })
    _new_project(cb, name, role_arn, spec)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=name)["build"]["id"]
    ctx.on_cleanup(lambda: _halt_then_delete(cb, ctx, build_id))
    build = _finished_build(cb, ctx, build_id, 900)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build ended {build['buildStatus']!r}; phases: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    report_arns = build.get("reportArns", [])
    assert len(report_arns) == 1, f"expected one report from the build, got {report_arns!r}"
    report = _settled_report(cb, ctx, report_arns[0])
    # The report has left GENERATING; only a failed or incomplete one lacks its coverage rows.
    assert report["status"] not in ("FAILED", "INCOMPLETE"), (
        f"coverage report ended {report['status']!r}"
    )

    expected = sorted(
        (path, round(100.0 * hits / lines, 2), hits, lines - hits)
        for path, lines, hits in _SOURCES
    )
    ascending = [(p, round(pct, 2), c, m) for p, pct, c, m in
                 _coverage_by_path(cb, report_arns[0], "ASCENDING")]
    assert ascending == expected, (
        f"sorted by file path ascending, the report read {ascending!r}; expected {expected!r}"
    )
    descending = [(p, round(pct, 2), c, m) for p, pct, c, m in
                  _coverage_by_path(cb, report_arns[0], "DESCENDING")]
    assert descending == expected[::-1], (
        f"sorted by file path descending, the report read {descending!r}; "
        f"expected {expected[::-1]!r}"
    )

    refusal = _refused(lambda: cb.describe_code_coverages(
        reportArn=report_arns[0], sortBy="FILE_NAME", sortOrder="ASCENDING"))
    assert refusal == (
        "InvalidInputException",
        "1 validation error detected: Value 'FILE_NAME' at 'sortBy' failed to satisfy constraint: "
        "Member must satisfy enum value set: [LINE_COVERAGE_PERCENTAGE, FILE_PATH]",
    ), (
        f"a sortBy of FILE_NAME gave {refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
