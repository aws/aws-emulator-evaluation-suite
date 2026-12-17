"""delete-experiment-is-rejected-while-a-reported-run-is-running."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-experiment-is-rejected-while-a-reported-run-is-running"
GROUP = "experiments"
SERVICES = ["cloudwatchomni"]

_RESULTS_PREFIX = "/aws/cloudwatch/experiments/"
_RUN_ID = "attempt-1"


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


def _listed_once_settled(ctx, cwo, service_name: str, eid: str, want: bool) -> bool:
    """Whether ListExperiments filtered by ``service_name`` returns ``eid``, re-read until ``want``."""
    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while True:
        listed = eid in [item["experimentId"]
                         for page in cwo.get_paginator("list_experiments").paginate(
                             targetServiceName=service_name)
                         for item in page["items"]]
        if listed is want or time.monotonic() > deadline:
            return listed
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteExperiment is refused with ConflictException while a reported run is RUNNING and
    the experiment and run stay readable; once the run is stopped the same delete succeeds.
    """
    cwo = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    group = _RESULTS_PREFIX + ctx.unique_name("sim2real-behav-cwo-exp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    role_arn = _results_role(ctx, group)
    service_name = ctx.unique_name("sim2real-behav-cwo-svc-")

    exp = _create_experiment(ctx, cwo, {
        "name": ctx.unique_name("sim2real-behav-cwo-exp-"),
        "target": {"name": "support bot", "serviceName": service_name, "environment": "beta",
                   "definition": {"custom": {}}},
        "experimentType": "DATASET",
        "experimentConfig": {"dataset": {"executionRoleArn": role_arn, "resultsLogGroup": group}},
        "tags": {"sim2real": CHECK},
    })
    eid = exp["experimentId"]
    ctx.on_cleanup(_teardown(lambda: cwo.delete_experiment(experimentId=eid)))
    assert re.fullmatch(r"exp-[0-9A-Z]{26}", eid), (
        "experimentId is not exp- and 26 uppercase letters or digits")
    assert re.fullmatch(r"arn:aws[a-z-]*:cloudwatch:[a-z0-9-]+:\d{12}:experiment/" + eid,
                        exp["experimentArn"]), "experimentArn does not end in experiment/<id>"
    assert exp["runCount"] == 0, f"a new experiment reported runCount {exp['runCount']!r}"

    put = cwo.put_experiment_run_results(
        experimentId=eid, runId=_RUN_ID,
        run={"producer": {"kind": "CUSTOM", "name": "nightly-eval"},
             "evaluators": [{"evaluatorId": "helpfulness"}],
             "dataset": {"source": "OTHER", "name": "support-questions", "caseCount": 2},
             "target": {"custom": {"version": "prompt-v2"}}},
        results=[{"caseId": "q1", "executionStatus": "COMPLETED",
                  "turns": [{"traceId": "5d1e0c3a9b7f42e6a8c1d2e3f4a5b6c7",
                             "input": "Where is my order?", "output": "It ships today."}],
                  "evaluators": [{"evaluatorId": "helpfulness", "score": 0.8}]}])
    ctx.on_cleanup(_teardown(
        lambda: cwo.stop_experiment_run(experimentId=eid, runId=_RUN_ID),
        "ResourceNotFoundException"))
    assert put["runCreated"] is True, f"the first report did not create the run: {put!r}"

    running = cwo.get_experiment_run(experimentId=eid, runId=_RUN_ID)["run"]
    assert (running["source"], running["status"]) == ("REPORTED", "RUNNING"), (
        f"a reported run that was never completed is {running['source']!r}/{running['status']!r}")

    assert _listed_once_settled(ctx, cwo, service_name, eid, want=True), (
        "the new experiment never appeared in ListExperiments filtered by its target service")

    refused = _refusal(lambda: cwo.delete_experiment(experimentId=eid))
    assert refused == (
        "ConflictException",
        "EXPERIMENT_HAS_ACTIVE_RUNS: the experiment has a run that is RUNNING or STOPPING. "
        "Stop its runs first"), f"DeleteExperiment with a RUNNING run answered {refused!r}"

    kept = cwo.get_experiment(experimentId=eid)["experiment"]
    assert kept["experimentId"] == eid and kept["runCount"] == 1, (
        f"after the refused delete GetExperiment showed id match {kept['experimentId'] == eid!r},"
        f" runCount {kept['runCount']!r}; expected the experiment with its one run")
    latest = kept.get("latestRun") or {}
    assert (latest.get("runId"), latest.get("status")) == (_RUN_ID, "RUNNING"), (
        f"latestRun after the refused delete was {latest!r}")

    stopped = cwo.stop_experiment_run(experimentId=eid, runId=_RUN_ID)["run"]
    assert (stopped["status"], stopped.get("statusReason")) == ("DID_NOT_FINISH", "STOPPED"), (
        f"StopExperimentRun left the run {stopped['status']!r}/{stopped.get('statusReason')!r}")

    cwo.delete_experiment(experimentId=eid)
    gone = _refusal(lambda: cwo.get_experiment(experimentId=eid))
    assert gone == ("ResourceNotFoundException", f"Experiment not found: {eid}"), (
        f"GetExperiment after the delete answered {gone!r}")
    assert not _listed_once_settled(ctx, cwo, service_name, eid, want=False), (
        "the deleted experiment is still listed under its target service")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
