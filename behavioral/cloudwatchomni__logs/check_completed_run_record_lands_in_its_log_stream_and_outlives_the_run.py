"""completed-run-record-lands-in-its-log-stream-and-outlives-the-run."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "completed-run-record-lands-in-its-log-stream-and-outlives-the-run"
GROUP = "experiments"
SERVICES = ["cloudwatchomni", "logs"]

_RESULTS_ROOT = "/aws/cloudwatch/experiments/"


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _writer_role(ctx, iam, log_group: str) -> str:
    """A role the experiment service assumes to check and write the results log group."""
    name = ctx.unique_name("sim2real-xsvc-exprole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudwatch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                "Resource": [group_arn, f"{group_arn}:*"],
            },
            {
                "Effect": "Allow",
                "Action": "logs:DescribeLogGroups",
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*",
            },
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="results-writer", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="results-writer"), "NoSuchEntity"
    ))
    return arn


def _delete_experiment(omni, experiment_id: str) -> None:
    """Delete the experiment, repeating while a large delete reports it is still in progress."""
    for attempt in range(8):
        try:
            omni.delete_experiment(experimentId=experiment_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 10))


def _assuming(fn):
    """Call ``fn``, repeating while the service cannot yet assume the newly created role."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if not message.startswith("EXECUTION_ROLE_NOT_ASSUMABLE") or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))


def _put(omni, **request) -> dict:
    return _assuming(lambda: omni.put_experiment_run_results(**request))


def _complete(omni, **request) -> dict:
    return _assuming(lambda: omni.complete_experiment_run(**request))


def _create_experiment(ctx, omni, role_arn: str, log_group: str) -> str:
    """Create a DATASET experiment, retrying the role's first use while IAM propagates."""
    request = dict(
        name=ctx.unique_name("sim2real-xsvc-exp-"),
        experimentType="DATASET",
        target={
            "name": "Answer service",
            "serviceName": "answer-service",
            "environment": "staging",
            "definition": {"custom": {}},
        },
        experimentConfig={"dataset": {"executionRoleArn": role_arn, "resultsLogGroup": log_group}},
        tags={"sim2real": CHECK},
    )
    experiment_id = _assuming(lambda: omni.create_experiment(**request))["experiment"]["experimentId"]
    ctx.on_cleanup(lambda: _delete_experiment(omni, experiment_id))
    return experiment_id


def _run_info() -> dict:
    return {
        "producer": {"kind": "CUSTOM", "name": "ci-evaluator"},
        "dataset": {"source": "FILE", "name": "travel-bookings", "version": "2", "caseCount": 2},
        "evaluators": [{"evaluatorId": "helpfulness", "ratingScale": "NUMERIC"}],
        "target": {"custom": {"version": "agent-v5"}},
    }


def _case(case_id: str, trace_id: str | None, score: float) -> dict:
    turn = {"input": f"question for {case_id}", "output": f"answer for {case_id}"}
    if trace_id is not None:
        turn["traceId"] = trace_id
    return {
        "caseId": case_id,
        "executionStatus": "COMPLETED",
        "turns": [turn],
        "evaluators": [{"evaluatorId": "helpfulness", "score": score}],
    }


def _read_stream(logs, log_group: str, stream: str) -> list[dict]:
    """Every record in ``stream``, following the forward token to the end; [] while it is absent."""
    records, token = [], None
    while True:
        request = {"logGroupName": log_group, "logStreamName": stream, "startFromHead": True}
        if token:
            request["nextToken"] = token
        try:
            page = logs.get_log_events(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
        records.extend(json.loads(e["message"]) for e in page["events"])
        if not page["events"] or page["nextForwardToken"] == token:
            return records
        token = page["nextForwardToken"]


def _records_by_name(ctx, logs, log_group: str, stream: str, want: dict) -> dict:
    """Poll ``stream`` until it holds at least ``want[name]`` records of each name; group them."""
    deadline = time.monotonic() + max(30.0, min(180.0, ctx.time_left() - 90.0))
    while True:
        grouped: dict = {}
        for record in _read_stream(logs, log_group, stream):
            grouped.setdefault(record.get("name"), []).append(record)
        if all(len(grouped.get(n, [])) >= k for n, k in want.items()):
            return grouped
        if time.monotonic() > deadline:
            counts = {n: len(v) for n, v in grouped.items()}
            raise AssertionError(f"stream {stream!r} holds {counts!r}; expected at least {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """Completing a reported run writes its run record to the log stream {experimentId}/{runId} of
    the experiment's results log group, and the record stays there after the run is deleted.
    """
    omni = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    log_group = _RESULTS_ROOT + ctx.unique_name("sim2real-xsvc-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException"
    ))
    role_arn = _writer_role(ctx, iam, log_group)
    experiment_id = _create_experiment(ctx, omni, role_arn, log_group)

    run_id = ctx.unique_name("sim2real-run-")
    _put(omni, 
        experimentId=experiment_id, runId=run_id, run=_run_info(),
        results=[
            _case("trip-1", "9b2f6c1d0e4a4f8b8c3d2e1f0a9b8c7d", 0.75),
            _case("trip-2", "3e5d7c9b1a2f4e6d8c0b2a4f6e8d0c2b", 0.25),
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: omni.stop_experiment_run(experimentId=experiment_id, runId=run_id),
        "ResourceNotFoundException",
    ))
    _complete(omni, experimentId=experiment_id, runId=run_id)

    stream = f"{experiment_id}/{run_id}"
    want = {"experiment.run": 1, "experiment.case": 2}
    grouped = _records_by_name(ctx, logs, log_group, stream, want)
    assert len(grouped["experiment.run"]) == 1, (
        f"the stream holds {len(grouped['experiment.run'])} run records, expected exactly one"
    )
    record = grouped["experiment.run"][0]
    attrs = record["attributes"]
    assert (attrs["experiment.id"], attrs["run.id"]) == (experiment_id, run_id), (
        "the run record names another experiment or run"
    )
    observed = {k: attrs.get(k) for k in (
        "run.source", "status", "dataset.version", "summary.casesTotal", "summary.notRun", "target",
    )}
    expected = {
        "run.source": "REPORTED", "status": "COMPLETED", "dataset.version": "2",
        "summary.casesTotal": 2, "summary.notRun": 0,
        "target": {"kind": "custom", "version": "agent-v5"},
    }
    assert observed == expected, f"run record attributes {observed!r}, expected {expected!r}"
    assert attrs["metrics"] == [{"evaluatorId": "helpfulness", "scoredCount": 2, "average": 0.5}], (
        f"run record metrics {attrs['metrics']!r}: two scores 0.75 and 0.25 average 0.5"
    )
    resource = record["resource"]["attributes"]
    service = (resource.get("service.name"), resource.get("deployment.environment.name"))
    assert service == ("answer-service", "staging"), (
        f"the run record's resource names {service!r}, not the experiment's target"
    )
    scores = {
        c["attributes"]["case.id"]: [e["score"] for e in c["attributes"]["evaluators"]]
        for c in grouped["experiment.case"]
    }
    assert scores == {"trip-1": [0.75], "trip-2": [0.25]}, f"case records carry scores {scores!r}"

    omni.delete_experiment_run(experimentId=experiment_id, runId=run_id)
    code, message = _error(lambda: omni.get_experiment_run(experimentId=experiment_id, runId=run_id))
    assert code == "ResourceNotFoundException", f"GetExperimentRun after the delete gave {code!r}"
    assert message == f"Experiment run not found: {run_id}", f"not-found message was {message!r}"
    kept = _records_by_name(ctx, logs, log_group, stream, want)
    assert kept["experiment.run"] == [record], (
        "the run record changed or vanished from the log stream once the run was deleted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
