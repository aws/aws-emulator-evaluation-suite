"""run-batch-naming-an-undeclared-evaluator-is-rejected-whole."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-batch-naming-an-undeclared-evaluator-is-rejected-whole"
GROUP = "experiments"
SERVICES = ["cloudwatchomni"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_SCORES = {"case-high": 0.75, "case-low": 0.25}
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


def _case_records(logs, group: str, run_id: str, want: int, budget_s: float) -> list[tuple]:
    """(case id, status) of each case record of ``run_id`` in ``group``, polled until ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        found = []
        kwargs = {"logGroupName": group}
        for _ in range(20):
            page = logs.filter_log_events(**kwargs)
            for event in page["events"]:
                body = json.loads(event["message"])
                attrs = body.get("attributes", {})
                if body.get("name") == "experiment.case" and attrs.get("run.id") == run_id:
                    found.append((attrs.get("case.id"), attrs.get("case.status")))
            if not page.get("nextToken"):
                break
            kwargs["nextToken"] = page["nextToken"]
        if len(found) >= want:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(found)} case record(s) of the run reached the results log group in "
                f"{budget_s:.0f}s, fewer than {want}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch whose second case names an evaluator the run does not declare is refused whole: the
    run is not created, its valid case reaches no results log record, and the corrected batch then
    succeeds under the same client token with one record per case.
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
        "dataset": {"source": "OTHER", "name": "support-questions", "caseCount": 2},
    }
    token = str(uuid.uuid4())
    bad = _case("case-low", _SCORES["case-low"])
    bad["evaluators"][0]["evaluatorId"] = "tone"
    refused = _error(lambda: omni.put_experiment_run_results(
        experimentId=exp_id, runId=run_id, clientToken=token, run=run_block,
        results=[_case("case-high", _SCORES["case-high"]), bad]))
    assert refused == (
        "ValidationException",
        "RESULT_EVALUATOR_UNKNOWN: results[1].evaluators[0].evaluatorId is 'tone', "
        "which the run doesn't declare",
    ), f"a batch naming an undeclared evaluator was refused with {refused!r}"
    gone = _error(lambda: omni.get_experiment_run(experimentId=exp_id, runId=run_id))
    assert gone[0] == "ResourceNotFoundException" and re.fullmatch(
        r"Experiment run not found: \S+", gone[1]
    ), f"after the refused batch the run read back with {gone!r}, not as never created"

    ok = omni.put_experiment_run_results(
        experimentId=exp_id, runId=run_id, clientToken=token, run=run_block,
        results=[_case("case-high", _SCORES["case-high"]), _case("case-low", _SCORES["case-low"])])
    assert ok["runCreated"] is True, f"the corrected batch did not create the run: {ok!r}"
    writes = sorted((w["caseId"], w["status"]) for w in ok["caseWrites"])
    # With no rule, a scored case that ran is COMPLETED rather than PASSED or FAILED.
    assert writes == [("case-high", "COMPLETED"), ("case-low", "COMPLETED")], (
        f"the corrected batch wrote {writes!r}"
    )
    summary = omni.get_experiment_run(experimentId=exp_id, runId=run_id)["run"]["summary"]
    got = (summary["casesTotal"], summary["casesReported"], summary["completed"])
    assert got == (2, 2, 2), (
        f"the run holds (total, reported, completed) {got!r}: the refused case-high must not "
        f"have been written twice"
    )

    omni.complete_experiment_run(experimentId=exp_id, runId=run_id)
    written = _case_records(logs, log_group, run_id, 2, max(30.0, min(120.0, _left(ctx) / 3)))
    # The refused batch carried a valid case-high too: had any of it been kept, a third record
    # would sit beside the two the accepted batch wrote.
    assert sorted(written) == [("case-high", "COMPLETED"), ("case-low", "COMPLETED")], (
        f"the results log group holds case records {sorted(written)!r} for the run"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
