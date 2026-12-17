"""describe-code-coverages-untokened-call-restarts-at-the-first-file."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-code-coverages-untokened-call-restarts-at-the-first-file"
GROUP = "reports"
SERVICES = ["codebuild"]

_TAG = "coverage-pages"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
# Per source file: line number -> hit count. Line coverage is the share of lines hit.
_FILES = {
    "lib/cart.py": {1: 1, 2: 1, 3: 0, 4: 1},
    "lib/billing.py": {1: 2, 2: 1, 3: 1, 4: 1, 5: 1},
    "lib/audit.py": {1: 0, 2: 0},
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


def _lcov() -> str:
    """LCOV INFO text for ``_FILES``, newlines written as printf escapes."""
    records = []
    for path, lines in _FILES.items():
        hit = sum(1 for h in lines.values() if h)
        body = ["TN:unit", f"SF:{path}", "FN:1,main", "FNDA:1,main", "FNF:1", "FNH:1"]
        body += [f"DA:{n},{hits}" for n, hits in lines.items()]
        # One branch pair on line 1, one side taken.
        body += ["BRDA:1,0,0,1", "BRDA:1,0,1,0", "BRF:2", "BRH:1"]
        body += [f"LF:{len(lines)}", f"LH:{hit}", "end_of_record"]
        records.append("\\n".join(body))
    return "\\n".join(records) + "\\n"


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx, group_arn) -> str:
    """A CodeBuild role allowed to write coverage into ``group_arn`` and nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cbcov-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="coverage-writer", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": group_arn, "Action": [
            "codebuild:CreateReport", "codebuild:UpdateReport",
            "codebuild:BatchPutCodeCoverages"]}],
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeCodeCoverages without a nextToken starts again at the first file, and following
    the tokens walks every file of the build's coverage report once, in FILE_PATH order.
    """
    cb = ctx.client("codebuild")
    group = ctx.unique_name("sim2real-cbcov-rg-")
    group_arn = cb.create_report_group(
        name=group, type="CODE_COVERAGE", exportConfig={"exportConfigType": "NO_EXPORT"},
        tags=[{"key": "sim2real", "value": _TAG}],
    )["reportGroup"]["arn"]
    ctx.on_cleanup(_teardown(lambda: cb.delete_report_group(arn=group_arn, deleteReports=True),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:codebuild:{ctx.region}:{ctx.account}:report-group/{re.escape(group)}",
        group_arn,
    ), "CreateReportGroup returned an ARN that is not report-group/<name> in this account"
    role_arn = _service_role(ctx, group_arn)

    project = ctx.unique_name("sim2real-cbcov-proj-")
    buildspec = json.dumps({
        "version": "0.2",
        "phases": {"build": {"commands": [
            "mkdir -p coverage",
            f"printf '{_lcov()}' > coverage/lcov.info",
        ]}},
        "reports": {group_arn: {"files": ["lcov.info"], "base-directory": "coverage",
                                "file-format": "LCOVINFO"}},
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
        f"the coverage build ended {build['buildStatus']!r}; phases "
        f"{[(p['phaseType'], p.get('phaseStatus'), p.get('contexts')) for p in build.get('phases', []) if p.get('phaseStatus') == 'FAILED']!r}"
    )
    reports = build.get("reportArns", [])
    assert len(reports) == 1, f"the build produced {len(reports)} reports, expected 1"
    report_arn = reports[0]
    assert re.fullmatch(
        rf"arn:[^:]+:codebuild:{ctx.region}:{ctx.account}"
        rf":report/{re.escape(group)}:[0-9a-f-]{{36}}",
        report_arn,
    ), "the build's report ARN is not 'report/<group>:<uuid>' in this account and Region"
    query = {"reportArn": report_arn, "maxResults": 1, "sortBy": "FILE_PATH",
             "sortOrder": "ASCENDING"}

    first = _until(lambda: cb.describe_code_coverages(**query),
                   lambda p: p["codeCoverages"] and p.get("nextToken"), _cap(ctx, 120),
                   "a first coverage page with a nextToken")
    again = cb.describe_code_coverages(**query)
    first_path = [c["filePath"] for c in first["codeCoverages"]]
    again_path = [c["filePath"] for c in again["codeCoverages"]]
    ordered = sorted(_FILES)
    assert first_path == again_path == ordered[:1], (
        f"untokened pages returned {first_path!r} then {again_path!r}, expected {ordered[:1]!r}"
    )

    walked, page = [], first
    for _ in range(len(_FILES) + 1):
        walked.extend(page["codeCoverages"])
        if not page.get("nextToken"):
            break
        page = cb.describe_code_coverages(**query, nextToken=page["nextToken"])
    paths = [c["filePath"] for c in walked]
    assert paths == ordered, f"walking the tokens visited {paths!r}, expected {ordered!r} once each"

    for c in walked:
        lines = _FILES[c["filePath"]]
        hit = sum(1 for h in lines.values() if h)
        want = (len(lines), hit, round(100.0 * hit / len(lines), 2))
        got = (c["linesMissed"] + c["linesCovered"], c["linesCovered"],
               round(c["lineCoveragePercentage"], 2))
        assert got == want, f"{c['filePath']!r} coverage (lines, covered, %) {got!r}, want {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
