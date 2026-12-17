"""code-coverage-pages-follow-next-token-across-build-report-files."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-coverage-pages-follow-next-token-across-build-report-files"
GROUP = "code-coverage"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"

# Per source file: (path, hit count per line). Coverage figures below derive from these.
_FILES = (
    ("pkg/delta.py", (1, 0, 1, 1)),
    ("pkg/kappa.py", (0, 1)),
    ("pkg/omega.py", (1, 1, 1, 1, 1)),
)


def _cobertura() -> str:
    """A Cobertura document whose per-line hits are exactly ``_FILES``."""
    classes = []
    for path, hits in _FILES:
        lines = "".join(f'<line number="{n}" hits="{h}"/>' for n, h in enumerate(hits, 1))
        rate = sum(1 for h in hits if h) / len(hits)
        classes.append(
            f'<class name="{path.split("/")[1][:-3]}" filename="{path}" line-rate="{rate}" '
            f'branch-rate="0"><methods/><lines>{lines}</lines></class>'
        )
    covered = sum(1 for _, hits in _FILES for h in hits if h)
    valid = sum(len(hits) for _, hits in _FILES)
    return (
        f'<?xml version="1.0"?><coverage line-rate="{covered / valid}" branch-rate="0" '
        f'lines-covered="{covered}" lines-valid="{valid}" branches-covered="0" '
        f'branches-valid="0" complexity="0" version="1" timestamp="1">'
        f'<sources><source>.</source></sources><packages><package name="pkg" '
        f'line-rate="{covered / valid}" branch-rate="0" complexity="0"><classes>'
        f'{"".join(classes)}</classes></package></packages></coverage>'
    )


def _expected(path: str) -> tuple[int, int, float]:
    hits = dict(_FILES)[path]
    covered = sum(1 for h in hits if h)
    return covered, len(hits) - covered, round(100.0 * covered / len(hits), 2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, group_arn: str) -> str:
    name = ctx.unique_name("sim2real-cb-cov-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["codebuild:CreateReport", "codebuild:UpdateReport",
                   "codebuild:BatchPutTestCases", "codebuild:BatchPutCodeCoverages"],
        "Resource": group_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="report-upload",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="report-upload"),
        "NoSuchEntity"))
    return arn


def _create_project(cb, **request) -> None:
    """CreateProject, waiting out a fresh role that CodeBuild cannot assume yet."""
    for attempt in range(10):
        try:
            cb.create_project(**request)
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidInputException" or "role" not in msg.lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_if_running(cb, build_id: str) -> None:
    build = cb.batch_get_builds(ids=[build_id])["builds"][0]
    if build["buildStatus"] == "IN_PROGRESS":
        cb.stop_build(id=build_id)
    deadline = time.monotonic() + 120
    while cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] == "IN_PROGRESS":
        if time.monotonic() > deadline:
            raise AssertionError("build still IN_PROGRESS 120 s after StopBuild")
        time.sleep(2)


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _pages(cb, report_arn: str, **filters) -> list[dict]:
    pages, token = [], None
    for _ in range(10):
        kwargs = dict(reportArn=report_arn, maxResults=1, sortBy="FILE_PATH",
                      sortOrder="ASCENDING", **filters)
        if token:
            kwargs["nextToken"] = token
        page = cb.describe_code_coverages(**kwargs)
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError("DescribeCodeCoverages still returned a nextToken after 10 pages")


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A build's coverage report read one file per page carries a nextToken while files remain,
    and following it yields every file once, in the order and with the counts the report holds.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_DescribeCodeCoverages.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/code-coverage-report.html"""
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    tag = [{"key": "sim2real", "value": CHECK}]

    group = ctx.unique_name("sim2real-cb-cov-")[:128]
    group_arn = cb.create_report_group(
        name=group, type="CODE_COVERAGE", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=tag)["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))

    role_arn = _make_role(ctx, iam, group_arn)

    buildspec = "\n".join([
        "version: 0.2",
        "phases:",
        "  build:",
        "    commands:",
        "      - printf '%s' \"$COVERAGE_DOC\" > coverage.xml",
        "      - test -s coverage.xml",
        "reports:",
        f"  {group_arn}:",
        "    files:",
        "      - coverage.xml",
        "    file-format: COBERTURAXML",
    ])
    project = ctx.unique_name("sim2real-cb-cov-proj-")[:150]
    _create_project(
        cb, name=project, source={"type": "NO_SOURCE", "buildspec": buildspec},
        artifacts={"type": "NO_ARTIFACTS"}, serviceRole=role_arn,
        environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                     "image": _IMAGE, "privilegedMode": False,
                     "environmentVariables": [{"name": "COVERAGE_DOC", "value": _cobertura(),
                                               "type": "PLAINTEXT"}]},
        logsConfig={"cloudWatchLogs": {"status": "DISABLED"}}, tags=tag)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, build_id))
    build = _poll(lambda: cb.batch_get_builds(ids=[build_id])["builds"][0],
                  lambda b: b["buildStatus"] != "IN_PROGRESS", 900, "a terminal build status")
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}; phases "
        f"{[(p.get('phaseType'), p.get('phaseStatus')) for p in build.get('phases', [])]!r}")
    report_arns = build.get("reportArns") or []
    assert len(report_arns) == 1, f"the build lists {len(report_arns)} report(s), expected 1"
    report_arn = report_arns[0]
    report = _poll(lambda: cb.batch_get_reports(reportArns=[report_arn])["reports"],
                   lambda r: r and r[0]["status"] != "GENERATING",
                   300, "a coverage report past GENERATING")[0]
    assert report["type"] == "CODE_COVERAGE", f"the build's report is of type {report['type']!r}"
    assert report["status"] not in ("FAILED", "DELETING"), (
        f"the coverage report ended with status {report['status']!r}")

    paths = sorted(p for p, _ in _FILES)
    whole = cb.describe_code_coverages(reportArn=report_arn, sortBy="FILE_PATH",
                                       sortOrder="ASCENDING")
    assert "nextToken" not in whole, "an unpaged read of three files still returned a nextToken"
    listed = [c["filePath"] for c in whole["codeCoverages"]]
    assert listed == paths, f"the report lists files {listed!r}, expected {paths!r}"
    for cov in whole["codeCoverages"]:
        got = (cov["linesCovered"], cov["linesMissed"], round(cov["lineCoveragePercentage"], 2))
        assert got == _expected(cov["filePath"]), (
            f"{cov['filePath']!r} reports covered/missed/percent {got!r}, "
            f"expected {_expected(cov['filePath'])!r}")

    pages = _pages(cb, report_arn)
    assert all(len(p["codeCoverages"]) <= 1 for p in pages), (
        f"maxResults=1 pages held {[len(p['codeCoverages']) for p in pages]!r} entries")
    walked = [c["filePath"] for p in pages for c in p["codeCoverages"]]
    assert walked == paths, f"following nextToken yielded {walked!r}, expected {paths!r}"
    with_more = [bool(p.get("nextToken")) for p in pages[:len(paths) - 1]]
    assert with_more == [True] * (len(paths) - 1), (
        f"pages before the last file carried a nextToken: {with_more!r}")
    assert {c["id"] for p in pages for c in p["codeCoverages"]} == {
        c["id"] for c in whole["codeCoverages"]}, "the paged entries are not the unpaged ones"

    restart = cb.describe_code_coverages(reportArn=report_arn, maxResults=1, sortBy="FILE_PATH",
                                         sortOrder="ASCENDING")["codeCoverages"]
    assert [c["filePath"] for c in restart] == paths[:1], (
        f"a read without nextToken began at {[c['filePath'] for c in restart]!r}, "
        f"not the first file {paths[0]!r}")

    floor = 60.0
    kept = [p for p in paths if _expected(p)[2] >= floor]
    filtered = [c["filePath"] for p in _pages(cb, report_arn, minLineCoveragePercentage=floor)
                for c in p["codeCoverages"]]
    assert filtered == kept, (
        f"paging with minLineCoveragePercentage={floor} yielded {filtered!r}, expected {kept!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
