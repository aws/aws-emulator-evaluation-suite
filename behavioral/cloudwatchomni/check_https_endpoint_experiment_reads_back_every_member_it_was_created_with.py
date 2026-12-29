"""https-endpoint-experiment-reads-back-every-member-it-was-created-with."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "https-endpoint-experiment-reads-back-every-member-it-was-created-with"
GROUP = "experiments"
SERVICES = ["cloudwatchomni"]


def _undo(delete, *gone_codes: str):
    """A cleanup for ``delete`` that tolerates only the codes meaning the resource is gone."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _settled(call):
    """Run ``call``, retrying only the refusals a just-created role or policy gives until IAM settles."""
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "")
            propagating = (
                (err["Code"] == "ValidationException"
                 and message.startswith("EXECUTION_ROLE_NOT_ASSUMABLE:"))
                or (err["Code"] == "AccessDeniedException"
                    and "was denied logs:DescribeLogGroups" in message)
            )
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _listed(ctx, omni, service: str) -> list[dict]:
    items, token = [], None
    while True:
        page = omni.list_experiments(targetServiceName=service,
                                     **({"nextToken": token} if token else {}))
        items.extend(page["items"])
        token = page.get("nextToken")
        left = ctx.time_left()
        if not token or (left is not None and left < 30):
            return items


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An experiment with an HTTPS endpoint target, trace log groups and trace stats off reads back
    from GetExperiment and ListExperiments with every member it was created with, and no runs.
    """
    omni = ctx.client("cloudwatchomni")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    results = "/aws/cloudwatch/experiments/" + ctx.unique_name("sim2real-behav-cwo-rb-")
    logs.create_log_group(logGroupName=results, logGroupClass="STANDARD", tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=results),
                         "ResourceNotFoundException"))
    spans = "/sim2real/spans/" + ctx.unique_name("sim2real-behav-cwo-rb-")
    logs.create_log_group(logGroupName=spans, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=spans),
                         "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-behav-cwo-rbrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudwatch.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{results}"
    iam.put_role_policy(RoleName=role, PolicyName="results-writer", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": [group_arn, f"{group_arn}:log-stream:*"]},
            {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}]}))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="results-writer"),
                         "NoSuchEntity"))

    name = ctx.unique_name("sim2real-behav-cwo-rb-")
    service = ctx.unique_name("sim2real-catalog-")
    target = {"name": "catalog search", "serviceName": service, "environment": "staging",
              "definition": {"httpsEndpoint": {"baseUrl": "https://example.org/search/v2"}}}
    config = {"dataset": {"executionRoleArn": role_arn, "resultsLogGroup": results,
                          "traceLogGroups": [spans], "collectTraceStats": False}}
    description = "ranking change against the current release"
    created = _settled(lambda: omni.create_experiment(
        name=name, description=description, clientToken=str(uuid.uuid4()), target=target,
        experimentType="DATASET", experimentConfig=config, tags={"sim2real": CHECK},
    ))["experiment"]
    exp_id = created["experimentId"]
    ctx.on_cleanup(_undo(lambda: omni.delete_experiment(experimentId=exp_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"exp-[0-9A-Z]{26}", exp_id), f"experimentId has shape {len(exp_id)} chars"

    got = omni.get_experiment(experimentId=exp_id)["experiment"]
    sent = {"name": name, "description": description, "target": target,
            "experimentType": "DATASET"}
    for member, value in sent.items():
        assert got.get(member) == value, (
            f"GetExperiment returned {member} {got.get(member)!r}, the create gave {value!r}"
        )
    dataset = dict(got["experimentConfig"]["dataset"])
    # A false collectTraceStats is the default, which the read may leave out.
    assert dataset.pop("collectTraceStats", False) is False, (
        f"trace stats were created off but read back as {got['experimentConfig']!r}"
    )
    expected = {k: v for k, v in config["dataset"].items() if k != "collectTraceStats"}
    assert dataset == expected, (
        f"GetExperiment returned dataset config {dataset!r}, the create gave {expected!r}"
    )
    assert (got["runCount"], got["experimentId"]) == (0, exp_id), (
        f"a new experiment reads runCount {got['runCount']!r}"
    )
    assert got["experimentArn"] == (
        f"arn:aws:cloudwatch:{ctx.region}:{ctx.account}:experiment/{exp_id}"
    ), "GetExperiment returned an ARN that does not name this account, Region and experiment"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        mine = [e for e in _listed(ctx, omni, service) if e["experimentId"] == exp_id]
        if mine or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(mine) == 1, "ListExperiments filtered by the target's service never listed it"
    for member in ("name", "target", "experimentType", "experimentConfig", "experimentArn"):
        assert mine[0].get(member) == got[member], (
            f"ListExperiments lists {member} {mine[0].get(member)!r}, GetExperiment {got[member]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
