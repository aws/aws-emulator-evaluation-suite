"""experiment-creation-rejects-a-role-denied-the-log-group-lookup."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "experiment-creation-rejects-a-role-denied-the-log-group-lookup"
GROUP = "experiments"
SERVICES = ["cloudwatchomni", "logs"]

_RESULTS_ROOT = "/aws/cloudwatch/experiments/"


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


def _role(ctx, iam, log_group: str) -> tuple[str, str]:
    """A role the experiment service may assume that can write the results log group but not
    look it up; returns its name and ARN."""
    name = ctx.unique_name("sim2real-xsvc-exprole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cloudwatch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _grant(ctx, iam, name, log_group, lookup=False)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="results-access"), "NoSuchEntity"
    ))
    return name, arn


def _grant(ctx, iam, role: str, log_group: str, *, lookup: bool) -> None:
    """Put the role's inline policy: stream writes always, DescribeLogGroups only with ``lookup``."""
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    statements = [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
        "Resource": [group_arn, f"{group_arn}:*"],
    }]
    if lookup:
        statements.append({
            "Effect": "Allow",
            "Action": "logs:DescribeLogGroups",
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:*",
        })
    iam.put_role_policy(
        RoleName=role, PolicyName="results-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )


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


def _attempt(ctx, omni, request: dict, *, retry_on: str | None = None):
    """CreateExperiment: the experiment id, or the (code, message) it was refused with.

    A role created moments earlier is retried until the service can assume it, and ``retry_on``
    names a refusal message retried while a policy change propagates. A created experiment is
    always registered for deletion, so an unexpected acceptance does not leak.
    """
    for attempt in range(8):
        try:
            experiment_id = omni.create_experiment(**request)["experiment"]["experimentId"]
        except ClientError as exc:
            code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            pending = message.startswith("EXECUTION_ROLE_NOT_ASSUMABLE") or message == retry_on
            if not pending or attempt == 7:
                return code, message
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(lambda: _delete_experiment(omni, experiment_id))
        return experiment_id
    raise AssertionError("unreachable: the attempt loop always returns")


def _experiment_names(omni) -> set[str]:
    names, token = set(), None
    while True:
        page = omni.list_experiments(**({"nextToken": token} if token else {}))
        names.update(item.get("name") for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateExperiment is refused when its execution role cannot look up the results log group,
    creating nothing; once the role is granted logs:DescribeLogGroups the same request succeeds.
    """
    omni = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    log_group = _RESULTS_ROOT + ctx.unique_name("sim2real-xsvc-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException"
    ))
    role_name, role_arn = _role(ctx, iam, log_group)
    name = ctx.unique_name("sim2real-xsvc-exp-")
    request = dict(
        name=name,
        experimentType="DATASET",
        target={
            "name": "Itinerary planner",
            "serviceName": "itinerary-planner",
            "environment": "test",
            "definition": {"custom": {}},
        },
        experimentConfig={"dataset": {"executionRoleArn": role_arn, "resultsLogGroup": log_group}},
        tags={"sim2real": CHECK},
    )

    refused = _attempt(ctx, omni, request)
    assert isinstance(refused, tuple), "CreateExperiment accepted a role denied logs:DescribeLogGroups"
    code, message = refused
    assert code == "AccessDeniedException", f"the role lacking the lookup was refused with {code!r}"
    denied = (
        f"{role_arn} was denied logs:DescribeLogGroups, which is needed to check log group {log_group}"
    )
    assert message == denied, f"refusal message was {message!r}, expected {denied!r}"
    assert name not in _experiment_names(omni), "the refused CreateExperiment left an experiment"

    _grant(ctx, iam, role_name, log_group, lookup=True)
    created = _attempt(ctx, omni, request, retry_on=denied)
    assert isinstance(created, str), f"with the lookup granted, CreateExperiment gave {created!r}"
    experiment = omni.get_experiment(experimentId=created)["experiment"]
    config = experiment["experimentConfig"]["dataset"]
    observed = (experiment["name"], config["executionRoleArn"], config["resultsLogGroup"])
    assert observed == (name, role_arn, log_group), (
        f"the created experiment reads back {observed!r}"
    )
    assert name in _experiment_names(omni), "the created experiment is not listed by name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
