"""online-evaluation-config-id-addresses-only-its-own-config."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "online-evaluation-config-id-addresses-only-its-own-config"
GROUP = "state"
SERVICES = ["bedrock-agentcore-control"]

NOT_FOUND = ("ResourceNotFoundException", "Online evaluation configuration not found")
RESULTS_PREFIX = "/aws/bedrock-agentcore/evaluations/results/"
CONFIG_ID_SHAPE = r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each CreateOnlineEvaluationConfig returns its own onlineEvaluationConfigId and ARN.

    Get and List resolve each id to its own name, and deleting one id leaves the other config live.
    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateOnlineEvaluationConfig.html
    """
    client = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    role_arn = _evaluation_role(ctx)

    group = ctx.unique_name("/sim2real/oeid/")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    made = {}
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real_oeid_{label}_")
        resp = _with_role_retry(lambda n=name: client.create_online_evaluation_config(
            onlineEvaluationConfigName=n,
            rule={"samplingConfig": {"samplingPercentage": 1.0}},
            dataSourceConfig={"cloudWatchLogs": {"logGroupNames": [group],
                                                 "serviceNames": ["sim2real-oeid-service"]}},
            insights=[{"insightId": "Builtin.Insight.UserIntent"}],
            evaluationExecutionRoleArn=role_arn,
            enableOnCreate=False,
            tags={"sim2real": CHECK},
        ))
        config_id = resp["onlineEvaluationConfigId"]
        # The service may create a results log group for the config; remove it after the config.
        ctx.on_cleanup(_teardown(
            lambda cid=config_id: logs.delete_log_group(logGroupName=RESULTS_PREFIX + cid),
            "ResourceNotFoundException"))
        ctx.on_cleanup(lambda cid=config_id: _delete_and_wait(client, cid))
        assert re.fullmatch(CONFIG_ID_SHAPE, config_id), (
            f"onlineEvaluationConfigId {config_id!r} is outside the id pattern"
        )
        made[label] = {"name": name, "id": config_id, "arn": resp["onlineEvaluationConfigArn"]}

    first, second = made["first"], made["second"]
    assert first["id"] != second["id"], "two configurations were given the same id"
    for cfg in (first, second):
        expected_arn = (f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:"
                        f"online-evaluation-config/{cfg['id']}")
        assert cfg["arn"] == expected_arn, (
            f"expected the ARN to end in the returned id; it ends in {cfg['arn'].rsplit('/', 1)[-1]!r}"
        )
        got = client.get_online_evaluation_config(onlineEvaluationConfigId=cfg["id"])
        assert got["onlineEvaluationConfigName"] == cfg["name"], (
            f"expected Get by id to resolve to {cfg['name']!r}, got {got['onlineEvaluationConfigName']!r}"
        )
        assert got["onlineEvaluationConfigArn"] == cfg["arn"], "Get by id answered with another ARN"

    listed = _poll_listing(client, lambda seen: first["id"] in seen and second["id"] in seen)
    for cfg in (first, second):
        assert listed.get(cfg["id"]) == cfg["name"], (
            f"expected the listing to map the id of {cfg['name']!r} to that name, got "
            f"{listed.get(cfg['id'])!r}"
        )

    client.delete_online_evaluation_config(onlineEvaluationConfigId=first["id"])
    gone = _refused_within(lambda: client.get_online_evaluation_config(
        onlineEvaluationConfigId=first["id"]))
    assert gone == NOT_FOUND, f"expected the deleted id to read {NOT_FOUND!r}, got {gone!r}"
    kept = client.get_online_evaluation_config(onlineEvaluationConfigId=second["id"])
    assert kept["onlineEvaluationConfigName"] == second["name"], (
        f"deleting the first id disturbed the second config: {kept['onlineEvaluationConfigName']!r}"
    )


def _evaluation_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-oeid-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:DescribeLogGroups", "logs:StartQuery", "logs:GetQueryResults"],
         "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{RESULTS_PREFIX}*"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="evaluation-reads",
                        PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name,
                                                            PolicyName="evaluation-reads"),
                             "NoSuchEntity"))
    return arn


def _with_role_retry(create, attempts=8):
    """A new role can be refused until IAM propagates it; retry that refusal only, with backoff."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return create()
        except ClientError as err:
            error = err.response["Error"]
            if (error["Code"] != "ValidationException" or "role" not in error.get("Message", "").lower()
                    or attempt == attempts - 1):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _poll_listing(client, done, timeout_s=60.0):
    deadline = time.monotonic() + timeout_s
    while True:
        seen, token = {}, None
        while True:
            page = client.list_online_evaluation_configs(**({"nextToken": token} if token else {}))
            seen.update({c["onlineEvaluationConfigId"]: c["onlineEvaluationConfigName"]
                         for c in page["onlineEvaluationConfigs"]})
            token = page.get("nextToken")
            if not token:
                break
        if done(seen) or time.monotonic() >= deadline:
            return seen
        time.sleep(2)


def _refused_within(read, timeout_s=180.0):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            read()
        except ClientError as err:
            return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
        if time.monotonic() >= deadline:
            raise AssertionError(f"configuration still readable after {timeout_s}s")
        time.sleep(2)


def _delete_and_wait(client, config_id: str) -> None:
    """Delete and wait until gone, so the role is removed only after nothing uses it."""
    try:
        client.delete_online_evaluation_config(onlineEvaluationConfigId=config_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    got = _refused_within(
        lambda: client.get_online_evaluation_config(onlineEvaluationConfigId=config_id))
    if got != NOT_FOUND:
        raise AssertionError(f"waiting for deletion, Get answered {got!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
