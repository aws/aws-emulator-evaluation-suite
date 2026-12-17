"""deleting-an-experiment-removes-its-runs-but-keeps-their-log-records."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleting-an-experiment-removes-its-runs-but-keeps-their-log-records"
GROUP = "experiments"
SERVICES = ["cloudwatchomni"]

_RESULTS_PREFIX = "/aws/cloudwatch/experiments/"
_SCORES = {"baseline-1": [1.0], "candidate-2": [0.25, 0.75]}


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn()`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(20.0, min(ceiling, left - 60.0))


def _results_role(ctx, group: str) -> str:
    """A role the CloudWatch service may assume for this account's experiments, writing to ``group``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-cwo-exprole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}, "ArnLike": {
            "aws:SourceArn": f"arn:aws:cloudwatch:{ctx.region}:{ctx.account}:experiment/*"}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                                       "logs:DescribeLogStreams"],
         "Resource": [group_arn, f"{group_arn}:*"]},
        {"Effect": "Allow", "Action": "logs:DescribeLogGroups",
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="results", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="results"),
                             "NoSuchEntity"))
    return arn


def _create_experiment(ctx, cwo, request: dict) -> dict:
    """CreateExperiment, retried only while the new role is not yet assumable or authorised."""
    deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    pause = 2.0
    for _ in range(10):
        try:
            return cwo.create_experiment(**request)["experiment"]
        except ClientError as exc:
            code, msg = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            settling = (code == "ValidationException"
                        and msg.startswith("EXECUTION_ROLE_NOT_ASSUMABLE:")) or (
                code == "AccessDeniedException" and "logs:DescribeLogGroups" in msg)
            if not settling or time.monotonic() + pause > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    raise AssertionError("the execution role never became usable for CreateExperiment")


def _report_and_complete(cwo, eid: str, run_id: str, scores: list) -> dict:
    """Report one scored case per score for ``run_id``, then complete the run."""
    cases = [{"caseId": f"case-{i}", "executionStatus": "COMPLETED",
              "turns": [{"traceId": f"{i + 1:032x}", "input": f"question {i}",
                         "output": f"answer {i}"}],
              "evaluators": [{"evaluatorId": "accuracy", "score": score}]}
             for i, score in enumerate(scores)]
    put = cwo.put_experiment_run_results(
        experimentId=eid, runId=run_id,
        run={"producer": {"kind": "CUSTOM", "name": "release-gate"},
             "evaluators": [{"evaluatorId": "accuracy"}],
             "dataset": {"source": "OTHER", "name": "regression-set", "caseCount": len(scores)},
             "target": {"custom": {"version": run_id}}},
        results=cases)
    assert put["runCreated"] is True, f"reporting {run_id!r} did not create it: {put!r}"
    return cwo.complete_experiment_run(experimentId=eid, runId=run_id)["run"]


def _stream_names(logs, group: str, eid: str) -> set:
    pages = logs.get_paginator("describe_log_streams").paginate(
        logGroupName=group, logStreamNamePrefix=f"{eid}/")
    return {s["logStreamName"] for page in pages for s in page["logStreams"]}


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Completed reported runs carry metrics computed from their cases and a log stream each in the
    results log group; DeleteExperiment removes the experiment and its runs but keeps those records.
    """
    cwo = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    group = _RESULTS_PREFIX + ctx.unique_name("sim2real-behav-cwo-exp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    role_arn = _results_role(ctx, group)

    exp = _create_experiment(ctx, cwo, {
        "name": ctx.unique_name("sim2real-behav-cwo-exp-"),
        "target": {"name": "search ranker", "serviceName": ctx.unique_name("sim2real-behav-cwo-svc-"),
                   "environment": "prod", "definition": {"custom": {}}},
        "experimentType": "DATASET",
        "experimentConfig": {"dataset": {"executionRoleArn": role_arn, "resultsLogGroup": group}},
        "tags": {"sim2real": CHECK},
    })
    eid = exp["experimentId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_experiment(experimentId=eid)))
    assert re.fullmatch(r"exp-[0-9A-Z]{26}", eid), (
        "experimentId is not exp- and 26 uppercase letters or digits")

    for run_id, scores in _SCORES.items():
        done = _report_and_complete(cwo, eid, run_id, scores)
        assert done["status"] == "COMPLETED", f"{run_id!r} ended {done['status']!r}"
        metric = done["metrics"][0]
        expected = (sum(scores) / len(scores), min(scores), max(scores), len(scores))
        actual = (metric["average"], metric["min"], metric["max"], metric["scoredCount"])
        assert actual == expected, f"{run_id!r} metrics were {actual!r}, expected {expected!r}"

    got = cwo.get_experiment(experimentId=eid)["experiment"]
    latest = got.get("latestRun") or {}
    assert (got["runCount"], got["targetRunCount"]) == (2, 2), (
        f"runCount/targetRunCount were {got['runCount']!r}/{got['targetRunCount']!r}, expected 2/2")
    assert (latest.get("runId"), latest.get("status")) == ("candidate-2", "COMPLETED"), (
        f"latestRun was {latest!r}, expected the second run COMPLETED")
    runs = {r["runId"] for page in cwo.get_paginator("list_experiment_runs").paginate(
        experimentId=eid) for r in page["items"]}
    assert runs == set(_SCORES), f"ListExperimentRuns returned {sorted(runs)!r}"

    want = {f"{eid}/{run_id}" for run_id in _SCORES}
    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while True:
        streams = _stream_names(logs, group, eid)
        if streams == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert streams == want, f"results log streams were {sorted(streams)!r}, expected {sorted(want)!r}"

    cwo.delete_experiment(experimentId=eid)
    gone = _refusal(lambda: cwo.get_experiment(experimentId=eid))
    assert gone == ("ResourceNotFoundException", f"Experiment not found: {eid}"), (
        f"GetExperiment after the delete answered {gone!r}")
    run_gone = _refusal(lambda: cwo.get_experiment_run(experimentId=eid, runId="baseline-1"))
    assert run_gone == ("ResourceNotFoundException", f"Experiment not found: {eid}"), (
        f"GetExperimentRun of a run of the deleted experiment answered {run_gone!r}")
    kept = _stream_names(logs, group, eid)
    assert kept == want, f"after the delete the results log streams were {sorted(kept)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
