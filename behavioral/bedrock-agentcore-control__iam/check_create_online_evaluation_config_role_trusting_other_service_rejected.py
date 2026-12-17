"""create-online-evaluation-config-role-trusting-other-service-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-online-evaluation-config-role-trusting-other-service-rejected"
GROUP = "permission-chain"
SERVICES = ["bedrock-agentcore-control", "iam"]

_CANNOT_ASSUME = (
    "The provided execution role cannot be assumed. Please verify the role exists and its trust "
    "policy allows this service to assume it."
)


def _trusting(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    })


def _refused(fn, on_accept):
    """(code, message) of the refusal ``fn`` raises; an acceptance is cleaned up and fails."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_accept(resp)
    raise AssertionError(
        f"CreateOnlineEvaluationConfig was expected to be refused but returned {resp.get('status')!r}"
    )


def _remove_config(bac, config_id):
    """Delete the configuration and wait until it reads as not found."""
    deadline = time.monotonic() + 300
    deleted = False
    while True:
        try:
            status = bac.get_online_evaluation_config(onlineEvaluationConfigId=config_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status not in ("CREATING", "UPDATING", "DELETING"):
            try:
                bac.delete_online_evaluation_config(onlineEvaluationConfigId=config_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation configuration still {status!r} after 300 s")
        time.sleep(2)


def _drop_results_groups(logs, prefix):
    """Delete every results log group the service made for this configuration."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
        for g in page["logGroups"]:
            try:
                logs.delete_log_group(logGroupName=g["logGroupName"])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise


def _config_names(bac):
    names, token = [], None
    while True:
        page = bac.list_online_evaluation_configs(**({"nextToken": token} if token else {}))
        names.extend(c["onlineEvaluationConfigName"] for c in page["onlineEvaluationConfigs"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateOnlineEvaluationConfig refuses an execution role AgentCore cannot assume and creates
    nothing; after the role's trust policy admits bedrock-agentcore the identical request succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations.html
    """
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    bac = ctx.client("bedrock-agentcore-control")

    group = ctx.unique_name("/sim2real/xsvc/spans-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group))
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    name = re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name("sim2real_xsvc_eval_"))[:48]
    results_prefix = f"/aws/bedrock-agentcore/evaluations/results/{name}-"
    role_name = ctx.unique_name("sim2real-xsvc-evalrole-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_trusting("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="read-agent-spans",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["logs:DescribeLogGroups", "logs:GetQueryResults"], "Resource": "*"},
                {
                    "Effect": "Allow",
                    "Action": "logs:StartQuery",
                    "Resource": [
                        f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}",
                        f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}:*",
                    ],
                },
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{results_prefix}*",
                },
            ],
        }),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-agent-spans"))

    def create():
        return bac.create_online_evaluation_config(
            onlineEvaluationConfigName=name,
            rule={"samplingConfig": {"samplingPercentage": 5.0}},
            dataSourceConfig={"cloudWatchLogs": {"logGroupNames": [group], "serviceNames": ["checkout-agent"]}},
            insights=[{"insightId": "Builtin.Insight.UserIntent"}],
            evaluationExecutionRoleArn=role_arn,
            enableOnCreate=False,
            tags={"sim2real": CHECK},
        )

    # The service writes this configuration's results to a log group under its own name.
    ctx.on_cleanup(lambda: _drop_results_groups(logs, results_prefix))

    def adopt(resp):
        ctx.on_cleanup(lambda cid=resp["onlineEvaluationConfigId"]: _remove_config(bac, cid))

    got = _refused(create, adopt)
    assert got == ("ValidationException", _CANNOT_ASSUME), (
        f"CreateOnlineEvaluationConfig with a role trusting only lambda returned {got!r}, "
        f"expected ('ValidationException', {_CANNOT_ASSUME!r})"
    )
    listed = _config_names(bac)
    assert name not in listed, "an evaluation configuration with the refused name was created anyway"

    iam.update_assume_role_policy(RoleName=role_name, PolicyDocument=_trusting("bedrock-agentcore.amazonaws.com"))

    created = None
    delay = 1.0
    for attempt in range(10):
        try:
            created = create()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # The trust policy update reaches the assuming service after a short delay.
            if (err["Code"], err["Message"]) != ("ValidationException", _CANNOT_ASSUME) or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    config_id = created["onlineEvaluationConfigId"]
    ctx.on_cleanup(lambda: _remove_config(bac, config_id))

    deadline = time.monotonic() + 300
    while True:
        config = bac.get_online_evaluation_config(onlineEvaluationConfigId=config_id)
        if config["status"] == "ACTIVE":
            break
        assert time.monotonic() < deadline, (
            f"evaluation configuration still {config['status']!r} after 300 s: {config.get('failureReason')!r}"
        )
        time.sleep(2)
    assert config["evaluationExecutionRoleArn"] == role_arn, "the configuration does not carry its execution role"
    assert config["executionStatus"] == "DISABLED", (
        f"a configuration created with enableOnCreate=False reads executionStatus {config['executionStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
