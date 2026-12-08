"""test-results-list-pages-each-run-test-case."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-results-list-pages-each-run-test-case"
GROUP = "build-workflow-tests"
SERVICES = ["bedrock"]

_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}$")
_WORKFLOW_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")
_TEST_CASE_ID = re.compile(r"^[0-9A-Z]{12}$")

_DEFINITION = {
    "version": "1",
    "types": [],
    "variables": [
        {"name": "hasHelmet", "type": "BOOL", "description": "Whether the cyclist wears a helmet."},
        {"name": "mayRide", "type": "BOOL", "description": "Whether the cyclist may ride on the track."},
    ],
    "rules": [{"id": "RULEHELMET01", "expression": "(=> mayRide hasHelmet)"}],
}

# Each expected finding is forced by RULEHELMET01: riding without a helmet contradicts it, while a
# helmeted rider is consistent with it but not entailed by it.
_CASES = [
    ("A cyclist without a helmet was allowed to ride on the track.", "INVALID", 0.6),
    ("A cyclist wearing a helmet was allowed to ride on the track.", "SATISFIABLE", 0.7),
]


def _wait_budget(ctx) -> float:
    left = ctx.time_left()
    return max(30.0, (240.0 if left is None else left) - 60.0)


def _poll(read, done, ctx, what):
    deadline = time.monotonic() + _wait_budget(ctx)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never reached its terminal state; last read {seen!r}")
        time.sleep(2)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(bedrock, arn, workflow_id, ctx):
    return _poll(
        lambda: bedrock.get_automated_reasoning_policy_build_workflow(policyArn=arn, buildWorkflowId=workflow_id),
        lambda r: r["status"] in ("COMPLETED", "FAILED", "CANCELLED"),
        ctx,
        f"build workflow {workflow_id}",
    )


def _drop_workflow(bedrock, arn, workflow_id, ctx):
    final = _settled(bedrock, arn, workflow_id, ctx)
    bedrock.delete_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowId=workflow_id, lastUpdatedAt=final["updatedAt"]
    )


def _drop_test_case(bedrock, arn, case_id):
    current = bedrock.get_automated_reasoning_policy_test_case(policyArn=arn, testCaseId=case_id)["testCase"]
    bedrock.delete_automated_reasoning_policy_test_case(
        policyArn=arn, testCaseId=case_id, lastUpdatedAt=current["updatedAt"]
    )


def _pages(bedrock, arn, workflow_id):
    """Every page of the build's test results, one result per page."""
    pages, token = [], None
    while True:
        kwargs = {"policyArn": arn, "buildWorkflowId": workflow_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_automated_reasoning_policy_test_results(**kwargs)
        pages.append(page["testResults"])
        token = page.get("nextToken")
        if not token:
            return pages
        assert len(pages) < 10, f"paging did not end: {pages!r}"


@tags("axis:happy-path", "cap:c4", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAutomatedReasoningPolicyTestResults lists one result per test case a test workflow ran, page by
    page, each echoing its test case and agreeing with GetAutomatedReasoningPolicyTestResult."""
    bedrock = ctx.client("bedrock")
    arn = bedrock.create_automated_reasoning_policy(
        name=ctx.unique_name("sim2real-artests-"),
        policyDefinition=_DEFINITION,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["policyArn"]
    ctx.on_cleanup(_teardown(
        lambda: bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True), "ResourceNotFoundException"
    ))
    assert _ARN.match(arn), f"policy ARN {arn!r} does not have the documented form"

    workflow_id = bedrock.start_automated_reasoning_policy_build_workflow(
        policyArn=arn, buildWorkflowType="IMPORT_POLICY", sourceContent={"policyDefinition": _DEFINITION}
    )["buildWorkflowId"]
    ctx.on_cleanup(_teardown(lambda: _drop_workflow(bedrock, arn, workflow_id, ctx), "ResourceNotFoundException"))
    assert _WORKFLOW_ID.match(workflow_id), f"build workflow id {workflow_id!r} does not have the documented form"
    status = _settled(bedrock, arn, workflow_id, ctx)["status"]
    assert status == "COMPLETED", f"import build ended {status!r}"

    cases = {}
    for guard, expected, threshold in _CASES:
        case_id = bedrock.create_automated_reasoning_policy_test_case(
            policyArn=arn,
            guardContent=guard,
            expectedAggregatedFindingsResult=expected,
            confidenceThreshold=threshold,
        )["testCaseId"]
        ctx.on_cleanup(_teardown(lambda cid=case_id: _drop_test_case(bedrock, arn, cid), "ResourceNotFoundException"))
        assert _TEST_CASE_ID.match(case_id), f"test case id {case_id!r} does not have the documented form"
        cases[case_id] = (guard, expected, threshold)

    # Until a test workflow runs them, the policy's test cases are listed as not started.
    untested = {
        r["testCase"]["testCaseId"]: (r["testRunStatus"], r.get("testRunResult"))
        for page in _pages(bedrock, arn, workflow_id)
        for r in page
    }
    assert untested == {cid: ("NOT_STARTED", None) for cid in cases}, f"results before any test ran: {untested!r}"

    # With no testCaseIds the workflow runs every test case of the policy.
    bedrock.start_automated_reasoning_policy_test_workflow(policyArn=arn, buildWorkflowId=workflow_id)

    def _finished(pages):
        results = [r for page in pages for r in page]
        return len(results) == len(cases) and all(r["testRunStatus"] in ("COMPLETED", "FAILED") for r in results)

    pages = _poll(lambda: _pages(bedrock, arn, workflow_id), _finished, ctx, "test workflow")
    assert all(len(page) == 1 for page in pages), f"pages of maxResults=1 held {[len(p) for p in pages]!r} results"
    results = {r["testCase"]["testCaseId"]: r for page in pages for r in page}
    assert sorted(results) == sorted(cases), f"listed test cases {sorted(results)!r}, expected {sorted(cases)!r}"

    for case_id, (guard, expected, threshold) in cases.items():
        listed = results[case_id]
        assert listed["testRunStatus"] == "COMPLETED", f"test case {case_id} ran {listed['testRunStatus']!r}"
        assert listed["policyArn"] == arn, f"result names policy {listed['policyArn']!r}, expected {arn!r}"
        echoed = listed["testCase"]
        assert (echoed["guardContent"], echoed["expectedAggregatedFindingsResult"]) == (guard, expected), (
            f"result echoes test case {echoed!r}"
        )
        assert echoed["confidenceThreshold"] == threshold, f"echoed threshold {echoed['confidenceThreshold']!r}"
        finding = listed.get("aggregatedTestFindingsResult")
        assert finding == expected, f"test case {case_id} found {finding!r}, the policy forces {expected!r}"
        assert listed["testRunResult"] == "PASSED", (
            f"test case {case_id} ran {listed['testRunResult']!r} although its finding matched the expected one"
        )
        single = bedrock.get_automated_reasoning_policy_test_result(
            policyArn=arn, buildWorkflowId=workflow_id, testCaseId=case_id
        )["testResult"]
        same = ("testRunStatus", "testRunResult", "aggregatedTestFindingsResult")
        assert {k: single.get(k) for k in same} == {k: listed.get(k) for k in same}, (
            f"GetAutomatedReasoningPolicyTestResult {single!r} disagrees with the listed {listed!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
