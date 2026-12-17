"""online-evaluation-config-absent-source-log-group-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "online-evaluation-config-absent-source-log-group-rejected"
GROUP = "evaluation-output"
SERVICES = ["bedrock-agentcore-control", "logs"]

_POLICY = "evaluation-logs"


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An online evaluation config reading traces from a log group name that does not exist in
    CloudWatch Logs is refused; the same request naming an existing group becomes ACTIVE.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CloudWatchLogsInputConfig.html
    """
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")

    source = ctx.unique_name("/sim2real-xsvc/evalsrc/")
    absent = ctx.unique_name("/sim2real-xsvc/evalnone/")
    result = ctx.unique_name("/sim2real-xsvc/evalout/")
    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, source))
    ctx.on_cleanup(lambda: _reap_log_group(logs, result))
    assert _group_names(logs, absent) == [], "the absent source log group exists"

    role = ctx.unique_name("sim2real-xsvc-evalsrc")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:"
    readable = [f"{group_arn}{g}{s}" for g in (source, absent) for s in ("", ":*")]
    permissions = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:DescribeLogGroups"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["logs:StartQuery", "logs:GetQueryResults"],
         "Resource": readable},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [f"{group_arn}{result}", f"{group_arn}{result}:*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY, PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY),
                             "NoSuchEntity"))

    base = "".join(c for c in ctx.unique_name("") if c.isalnum())
    live_name = ("sim2realEvalSrc" + base)[:48]
    absent_name = ("sim2realEvalNone" + base)[:48]

    def create(name, source_group):
        return control.create_online_evaluation_config(
            onlineEvaluationConfigName=name,
            rule={"samplingConfig": {"samplingPercentage": 1.0}},
            dataSourceConfig={"cloudWatchLogs": {"logGroupNames": [source_group],
                                                 "serviceNames": ["sim2real-agent.DEFAULT"]}},
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            outputConfig={"cloudWatchConfig": {"logGroupName": result}},
            evaluationExecutionRoleArn=role_arn,
            enableOnCreate=False,
            tags={"sim2real": CHECK})

    def delete_config(config_id):
        _teardown(lambda: control.delete_online_evaluation_config(
            onlineEvaluationConfigId=config_id), "ResourceNotFoundException")()
        _gone(lambda: control.get_online_evaluation_config(onlineEvaluationConfigId=config_id))

    def listed_names():
        names = []
        for page in control.get_paginator("list_online_evaluation_configs").paginate():
            names.extend(c["onlineEvaluationConfigName"] for c in page["onlineEvaluationConfigs"])
        return names

    # Positive control first: it also waits out the new role becoming assumable.
    made = _create_with_fresh_role(lambda: create(live_name, source))
    config_id = made["onlineEvaluationConfigId"]
    ctx.on_cleanup(lambda: delete_config(config_id))
    settled = _until(
        lambda: control.get_online_evaluation_config(onlineEvaluationConfigId=config_id),
        lambda r: r["status"] != "CREATING", budget_s=240, what="config leaving CREATING")
    assert settled["status"] == "ACTIVE", (
        f"the control config settled at {settled['status']!r}: {settled.get('failureReason')!r}")
    read = settled["dataSourceConfig"]["cloudWatchLogs"]["logGroupNames"]
    assert read == [source], f"the control config reads {len(read)} log group(s), expected 1"

    try:
        got = ("ok", create(absent_name, absent))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    if got[0] == "ok":
        ctx.on_cleanup(lambda cid=got[1]["onlineEvaluationConfigId"]: delete_config(cid))
    assert got == ("ValidationException", "One or more specified log groups do not exist"), (
        f"a source log group that does not exist was answered {got!r}")
    names = listed_names()
    assert absent_name not in names, "the refused request left a config listed under its name"
    assert live_name in names, "ListOnlineEvaluationConfigs omits the control config"
    assert _group_names(logs, absent) == [], "the refused request created the source log group"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
