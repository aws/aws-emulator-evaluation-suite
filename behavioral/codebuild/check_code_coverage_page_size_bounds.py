"""code-coverage-page-size-bounds."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-coverage-page-size-bounds"
GROUP = "reports"
SERVICES = ["codebuild"]

_COBERTURA = (
    '<?xml version="1.0" ?>\n'
    '<coverage line-rate="0.8333" branch-rate="0" lines-covered="5" lines-valid="6" '
    'branches-covered="0" branches-valid="0" complexity="0" version="1" timestamp="1">\n'
    '<sources><source>.</source></sources>\n'
    '<packages><package name="lib" line-rate="0.8333" branch-rate="0" complexity="0"><classes>\n'
    '<class name="alpha" filename="lib/alpha.py" line-rate="1" branch-rate="0" complexity="0">'
    '<methods/><lines><line number="1" hits="2"/><line number="2" hits="1"/>'
    '<line number="3" hits="4"/><line number="4" hits="1"/></lines></class>\n'
    '<class name="beta" filename="lib/beta.py" line-rate="0.5" branch-rate="0" complexity="0">'
    '<methods/><lines><line number="1" hits="1"/><line number="2" hits="0"/></lines></class>\n'
    '</classes></package></packages>\n'
    '</coverage>\n'
)


def _spec() -> str:
    body = "".join(f"        {line}\n" for line in _COBERTURA.splitlines())
    return (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        "      - |\n"
        "        cat > cobertura.xml <<'XML'\n"
        f"{body}"
        "        XML\n"
        "reports:\n"
        "  cov:\n"
        "    files:\n"
        "      - cobertura.xml\n"
        "    file-format: COBERTURAXML\n"
    )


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {result!r}")


def _cap(ctx, want_s: float, margin_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - margin_s))


def _new_project(cb, **kwargs) -> None:
    """CreateProject, retried while CodeBuild cannot assume the just-created role."""
    pause = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)


def _finished(ctx, cb, build_id: str, margin_s: float = 60.0) -> dict:
    deadline = time.monotonic() + _cap(ctx, 240.0, margin_s)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() >= deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} at the deadline")
        time.sleep(2)


def _stop_all(ctx, cb, project: str) -> None:
    """Stop any build of the project still running and wait for it before deletions."""
    ids: list[str] = []
    for page in cb.get_paginator("list_builds_for_project").paginate(projectName=project):
        ids.extend(page["ids"])
    for build in (cb.batch_get_builds(ids=ids)["builds"] if ids else []):
        if not build["buildComplete"]:
            cb.stop_build(id=build["id"])
    for build_id in ids:
        _finished(ctx, cb, build_id, margin_s=5.0)


def _rows(page: dict) -> list[tuple]:
    return [(c["filePath"], c["linesCovered"], c["linesMissed"], c["lineCoveragePercentage"])
            for c in page["codeCoverages"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """DescribeCodeCoverages pages a build's coverage report at maxResults 1 and returns it whole at
    100, and refuses maxResults 0 and 101, outside the documented range of 1 to 100.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_DescribeCodeCoverages.html
    """
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")
    role = ctx.unique_name("sim2real-behav-cbcov-role-")
    project = ctx.unique_name("sim2real-behav-cbcov-")
    policy = "sim2real-coverage-report"
    group_arn = f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report-group/{project}-cov"

    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["codebuild:CreateReportGroup", "codebuild:CreateReport",
                                  "codebuild:UpdateReport", "codebuild:BatchPutCodeCoverages",
                                  "codebuild:BatchPutTestCases"],
                       "Resource": group_arn}],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                             "NoSuchEntity"))
    # The build creates this report group on first use; it goes once the build is settled.
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))

    _new_project(
        cb, name=project,
        source={"type": "NO_SOURCE", "buildspec": _spec()},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": "aws/codebuild/amazonlinux-x86_64-standard:5.0",
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}, "s3Logs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))
    ctx.on_cleanup(lambda: _stop_all(ctx, cb, project))

    build = _finished(ctx, cb, cb.start_build(projectName=project)["build"]["id"])
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build ended {build['buildStatus']!r}: "
        f"{[(p['phaseType'], p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    report_arns = build.get("reportArns", [])
    assert len(report_arns) == 1, f"the build produced reports {report_arns!r}"
    report_arn = report_arns[0]
    assert report_arn.startswith(f"arn:aws:codebuild:{ctx.region}:{ctx.account}:report/{project}-cov:"), (
        f"report arn has an unexpected form ({len(report_arn)} chars)"
    )
    order = {"reportArn": report_arn, "sortBy": "FILE_PATH", "sortOrder": "ASCENDING"}

    alpha = ("lib/alpha.py", 4, 0, 100.0)
    beta = ("lib/beta.py", 1, 1, 50.0)
    deadline = time.monotonic() + _cap(ctx, 60.0, 40.0)
    while True:
        whole = cb.describe_code_coverages(maxResults=100, **order)
        if len(whole["codeCoverages"]) >= 2 or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert _rows(whole) == [alpha, beta], f"maxResults 100 returned {_rows(whole)!r}"
    assert "nextToken" not in whole, "maxResults 100 over two files should end the listing"

    first = cb.describe_code_coverages(maxResults=1, **order)
    assert _rows(first) == [alpha], f"the first page of one was {_rows(first)!r}"
    assert first.get("nextToken"), "a page of one out of two files carried no nextToken"
    second = cb.describe_code_coverages(maxResults=1, nextToken=first["nextToken"], **order)
    assert _rows(second) == [beta], f"the second page of one was {_rows(second)!r}"
    assert "nextToken" not in second, "the page holding the last file should end the listing"

    # The SDK refuses a value under the model minimum before sending; this client sends it as is.
    raw = ctx.client("codebuild", config=Config(parameter_validation=False))
    bounds = {0: "greater than or equal to 1", 101: "less than or equal to 100"}
    for size, bound in bounds.items():
        got = _refused(lambda size=size: raw.describe_code_coverages(maxResults=size, **order))
        want = (
            f"1 validation error detected: Value '{size}' at 'maxResults' failed to satisfy "
            f"constraint: Member must have value {bound}"
        )
        assert got == ("InvalidInputException", want), f"maxResults {size} was answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
