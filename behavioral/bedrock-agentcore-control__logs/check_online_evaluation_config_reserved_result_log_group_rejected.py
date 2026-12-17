"""online-evaluation-config-reserved-result-log-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "online-evaluation-config-reserved-result-log-group-rejected"
GROUP = "evaluation-output"
SERVICES = ["bedrock-agentcore-control", "logs"]

_POLICY = "evaluation-logs"
_RESERVED = "/aws/bedrock-agentcore/evaluations/"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=120.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _group_names(logs, prefix):
    names = []
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
        names.extend(g["logGroupName"] for g in page["logGroups"])
    return names


def _until(read, done, *, budget_s, what):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` with the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _create_with_fresh_role(create):
    """Run ``create()``, retrying while the new execution role is not yet assumable."""
    for attempt in range(8):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] != "ValidationException" or "role" not in err["Message"].lower():
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _gone(read, *, budget_s=180.0):
    """Poll ``read()`` until it raises ResourceNotFoundException; return that message."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s}s after delete: status {got.get('status')!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the refused call; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {sorted(got)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An online evaluation config whose output log group sits under the service-reserved evaluations
    namespace is refused, and no such group appears in CloudWatch Logs; an own name is created.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CloudWatchOutputConfig.html
    """
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")

    source = ctx.unique_name("/sim2real-xsvc/evalsrc/")
    result = ctx.unique_name("/sim2real-xsvc/evalout/")
    reserved = _RESERVED + ctx.unique_name("sim2real-")
    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, source))
    ctx.on_cleanup(lambda: _reap_log_group(logs, result))
    ctx.on_cleanup(lambda: _reap_log_group(logs, reserved))

    role = ctx.unique_name("sim2real-xsvc-evalres")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:"
    writable = [f"{group_arn}{g}{s}" for g in (result, reserved) for s in ("", ":*")]
    permissions = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:DescribeLogGroups"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:StartQuery", "logs:GetQueryResults"],
         "Resource": [f"{group_arn}{source}", f"{group_arn}{source}:*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": writable}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))

    name = "sim2realEvalRes" + "".join(c for c in ctx.unique_name("") if c.isalnum())
    name = name[:48]

    def create(output_group):
        return control.create_online_evaluation_config(
            onlineEvaluationConfigName=name,
            rule={"samplingConfig": {"samplingPercentage": 1.0}},
            dataSourceConfig={"cloudWatchLogs": {"logGroupNames": [source],
                                                 "serviceNames": ["sim2real-agent.DEFAULT"]}},
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            outputConfig={"cloudWatchConfig": {"logGroupName": output_group}},
            evaluationExecutionRoleArn=role_arn,
            enableOnCreate=False,
            tags={"sim2real": CHECK})

    def listed_names():
        names = []
        for page in control.get_paginator("list_online_evaluation_configs").paginate():
            names.extend(c["onlineEvaluationConfigName"] for c in page["onlineEvaluationConfigs"])
        return names

    got = _refusal(lambda: create(reserved))
    want = ("ValidationException",
            "outputConfig.cloudWatchConfig.logGroupName must not be under the service-reserved "
            f"namespace '{_RESERVED}'.")
    assert got == want, f"a reserved-namespace output log group was answered {got!r}"
    assert name not in listed_names(), "the refused request left a config listed under its name"
    assert _group_names(logs, reserved) == [], "the refused request created the reserved log group"

    made = _create_with_fresh_role(lambda: create(result))
    config_id = made["onlineEvaluationConfigId"]

    def delete_config():
        _teardown(lambda: control.delete_online_evaluation_config(
            onlineEvaluationConfigId=config_id), "ResourceNotFoundException")()
        _gone(lambda: control.get_online_evaluation_config(onlineEvaluationConfigId=config_id))

    ctx.on_cleanup(delete_config)
    settled = _until(
        lambda: control.get_online_evaluation_config(onlineEvaluationConfigId=config_id),
        lambda r: r["status"] != "CREATING", budget_s=240, what="config leaving CREATING")
    assert settled["status"] == "ACTIVE", (
        f"the control config settled at {settled['status']!r}: {settled.get('failureReason')!r}")
    names = _until(lambda: _group_names(logs, result), lambda n: n == [result],
                   budget_s=120, what="control result log group present in CloudWatch Logs")
    assert names == [result], f"CloudWatch Logs lists {len(names)} group(s) under the control name"
    assert _group_names(logs, reserved) == [], "the reserved log group appeared after the control"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
