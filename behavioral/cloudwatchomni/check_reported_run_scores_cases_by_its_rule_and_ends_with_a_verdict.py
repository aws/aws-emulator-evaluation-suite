"""reported-run-scores-cases-by-its-rule-and-ends-with-a-verdict."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reported-run-scores-cases-by-its-rule-and-ends-with-a-verdict"
GROUP = "experiments"
SERVICES = ["cloudwatchomni"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_SCORES = {"case-high": 0.75, "case-low": 0.25, "case-mid": 0.5}
_EVALUATOR = "answer_quality"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _left(ctx, default: float = 240.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _create_role(ctx, iam, name: str, log_group_arn: str) -> str:
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": [log_group_arn, f"{log_group_arn}:log-stream:*"]},
                      {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="results", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="results"), "NoSuchEntity"))
    return arn


def _create_experiment(ctx, omni, name: str, role_arn: str, log_group: str) -> str:
    """Create the experiment, retrying only while the new role is not yet assumable."""
    deadline = time.monotonic() + max(30.0, min(120.0, _left(ctx) / 3))
    delay = 2.0
    for _ in range(10):
        try:
            exp = omni.create_experiment(
                name=name, clientToken=str(uuid.uuid4()),
                target={"name": name, "serviceName": "checkout-assistant", "environment": "staging",
                        "definition": {"custom": {}}},
                experimentType="DATASET",
                experimentConfig={"dataset": {"executionRoleArn": role_arn,
                                              "resultsLogGroup": log_group}},
                tags={"sim2real": CHECK},
            )["experiment"]
            assert re.fullmatch(r"exp-[0-9A-Z]{26}", exp["experimentId"]), (
                f"CreateExperiment experimentId {exp['experimentId']!r}"
            )
            return exp["experimentId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or (
                time.monotonic() > deadline
            ):
                raise
            time.sleep(delay)  # IAM propagation of the role just created
            delay = min(delay * 2, 16.0)
    raise AssertionError("the experiment was not created within 10 attempts")


def _delete_experiment(omni, exp_id: str) -> None:
    """Delete the experiment and wait until it reads as gone, before its role and log group go."""
    try:
        omni.delete_experiment(experimentId=exp_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            omni.get_experiment(experimentId=exp_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted experiment still reads back after 60s")
        time.sleep(2)


def _end_and_delete_run(omni, exp_id: str, run_id: str) -> None:
    """Complete the run if it is still open, then delete it; a run never created is gone."""
    try:
        status = omni.get_experiment_run(experimentId=exp_id, runId=run_id)["run"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "RUNNING":
        omni.complete_experiment_run(experimentId=exp_id, runId=run_id)
    omni.delete_experiment_run(experimentId=exp_id, runId=run_id)


def _case(case_id: str, score: float) -> dict:
    return {
        "caseId": case_id, "executionStatus": "COMPLETED",
        "turns": [{"traceId": uuid.uuid4().hex, "input": f"question for {case_id}",
                   "output": f"answer for {case_id}"}],
        "evaluators": [{"evaluatorId": _EVALUATOR, "score": score}],
    }


def _record_lines(logs, group: str, run_id: str, cases: int, budget_s: float) -> list[str]:
    """Poll the results log group until ``cases`` case records of the run are there."""
    deadline = time.monotonic() + budget_s
    while True:
        events = []
        kwargs = {"logGroupName": group}
        for _ in range(20):
            page = logs.filter_log_events(**kwargs)
            events.extend(e["message"] for e in page["events"])
            if not page.get("nextToken"):
                break
            kwargs["nextToken"] = page["nextToken"]
        hits = [m for m in events if run_id in m]
        if sum('"experiment.case"' in m for m in hits) >= cases:
            return hits
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(hits)} event(s) naming the run reached the results log group in "
                f"{budget_s:.0f}s, fewer than {cases} case records"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A reported run is created by its first batch, grades each case by the run's rule, counts an
    unreported case as not run, completes with the verdict its gate implies and writes its record
    to the results log group; a completed run accepts no more cases.
    """
    omni = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    # Results log groups live under the prefix the execution role writes to.
    log_group = "/aws/cloudwatch/experiments/" + ctx.unique_name("sim2real-behav-cwo-exp-")
    role_name = ctx.unique_name("sim2real-behav-cwo-exp-")
    exp_name = ctx.unique_name("sim2real-behav-cwo-exp-")
    run_id = ctx.unique_name("sim2real-run-")

    logs.create_log_group(logGroupName=log_group, logGroupClass="STANDARD",
                          tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))
    group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=log_group)["logGroups"]
        if g["logGroupName"] == log_group
    ).removesuffix(":*")
    role_arn = _create_role(ctx, iam, role_name, group_arn)

    exp_id = _create_experiment(ctx, omni, exp_name, role_arn, log_group)
    ctx.on_cleanup(lambda: _delete_experiment(omni, exp_id))
    ctx.on_cleanup(lambda: _end_and_delete_run(omni, exp_id, run_id))

    run_block = {
        "producer": {"kind": "CUSTOM", "name": "release-gate"},
        "evaluators": [{"evaluatorId": _EVALUATOR, "ratingScale": "NUMERIC"}],
        "rule": {"source": "INLINE",
                 "caseCriteria": [{"evaluator": {"evaluatorId": _EVALUATOR,
                                                 "threshold": {"minScore": 0.4}}}],
                 "gates": [{"metric": {"passRate": {}}, "bound": {"min": 0.6}}]},
        "dataset": {"source": "OTHER", "name": "support-questions", "caseCount": 4},
        "target": {"custom": {"version": "candidate-7"}},
    }
    first = omni.put_experiment_run_results(
        experimentId=exp_id, runId=run_id, clientToken=str(uuid.uuid4()), run=run_block,
        results=[_case("case-high", _SCORES["case-high"]), _case("case-low", _SCORES["case-low"])],
    )
    assert first["runCreated"] is True, f"the first batch for a new runId reported {first!r}"
    assert (first["experimentId"], first["runId"]) == (exp_id, run_id), (
        f"the first batch answered for {first['experimentId']!r}/{first['runId']!r}"
    )
    writes = {w["caseId"]: w["status"] for w in first["caseWrites"]}
    assert writes == {"case-high": "PASSED", "case-low": "FAILED"}, (
        f"cases scored 0.75 and 0.25 against minScore 0.4 were written as {writes!r}"
    )

    second = omni.put_experiment_run_results(
        experimentId=exp_id, runId=run_id, clientToken=str(uuid.uuid4()),
        results=[_case("case-mid", _SCORES["case-mid"])],
    )
    assert second["runCreated"] is False, f"a later batch claimed to create the run: {second!r}"
    assert [(w["caseId"], w["status"]) for w in second["caseWrites"]] == [("case-mid", "PASSED")], (
        f"a case scored 0.5 against minScore 0.4 was written as {second['caseWrites']!r}"
    )

    running = omni.get_experiment_run(experimentId=exp_id, runId=run_id)["run"]
    assert (running["source"], running["status"]) == ("REPORTED", "RUNNING"), (
        f"an open reported run read back as {running['source']!r}/{running['status']!r}"
    )
    counts = {k: running["summary"][k] for k in
              ("casesTotal", "casesReported", "passed", "failed", "notRun")}
    assert counts == {"casesTotal": 4, "casesReported": 3, "passed": 2, "failed": 1, "notRun": 1}, (
        f"three cases reported of four declared were summarised as {counts!r}"
    )
    assert abs(running["summary"]["passRate"] - 2 / 3) < 1e-9, (
        f"an open run with 2 of 3 reported cases passing had passRate "
        f"{running['summary']['passRate']!r}"
    )
    metric = running["metrics"][0]
    got = (metric["evaluatorId"], metric["average"], metric["min"], metric["max"],
           metric["scoredCount"], metric["passedCount"])
    assert got == (_EVALUATOR, 0.5, 0.25, 0.75, 3, 2), (
        f"the scores {sorted(_SCORES.values())} were aggregated as {got!r}"
    )

    listed = []
    kwargs = {"experimentId": exp_id}
    for _ in range(20):
        page = omni.list_experiment_runs(**kwargs)
        listed.extend(r["runId"] for r in page["items"])
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    assert run_id in listed, f"ListExperimentRuns did not list the run among {len(listed)} run(s)"

    omni.complete_experiment_run(experimentId=exp_id, runId=run_id)
    final = omni.get_experiment_run(experimentId=exp_id, runId=run_id)["run"]
    assert final["status"] == "COMPLETED", f"a completed run read back as {final['status']!r}"
    # At completion the declared but unreported case counts as not run, so the pass rate is 2 of 4.
    assert final["summary"]["passRate"] == 0.5, (
        f"a completed run with 2 of 4 declared cases passing had passRate "
        f"{final['summary']['passRate']!r}"
    )
    verdict = (final.get("verdict"), final.get("verdictReasonCode"))
    assert verdict == ("FAILED", "PASS_RATE_BELOW_MIN"), (
        f"a pass rate of 0.5 under a 0.6 gate gave verdict "
        f"{final.get('verdict')!r}/{final.get('verdictReasonCode')!r}"
    )
    gate = [c for c in final["checks"] if "passRate" in c["metric"]]
    assert [(c["observed"], c["passed"], c["decisive"]) for c in gate] == [(0.5, False, True)], (
        f"the passRate gate's check read {gate!r}"
    )

    late = _error(lambda: omni.put_experiment_run_results(
        experimentId=exp_id, runId=run_id, clientToken=str(uuid.uuid4()),
        results=[_case("case-extra", 0.9)]))
    assert late == ("ConflictException", "RUN_TERMINAL: the run has ended or is ending"), (
        f"a batch for a completed run was refused with {late!r}"
    )
    after = omni.get_experiment_run(experimentId=exp_id, runId=run_id)["run"]["summary"]
    assert after["casesReported"] == 3, (
        f"the refused batch changed the reported case count to {after['casesReported']!r}"
    )

    records = {}
    for line in _record_lines(logs, log_group, run_id, 3, max(30.0, min(120.0, _left(ctx) / 3))):
        event = json.loads(line)
        attrs = event["attributes"]
        if event["name"] == "experiment.case" and attrs.get("run.id") == run_id:
            records[attrs["case.id"]] = attrs["case.status"]
    assert records == {"case-high": "PASSED", "case-low": "FAILED", "case-mid": "PASSED"}, (
        f"the results log group holds case records {records!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
