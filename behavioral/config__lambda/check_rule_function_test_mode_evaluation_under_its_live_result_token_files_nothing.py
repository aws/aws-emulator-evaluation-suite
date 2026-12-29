"""rule-function-test-mode-evaluation-under-its-live-result-token-files-nothing."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-function-test-mode-evaluation-under-its-live-result-token-files-nothing"
GROUP = "cross-service"
SERVICES = ["config", "lambda"]

# Config first runs a new periodic rule within a few minutes of creating it.
_FIRST_RUN_BUDGET_S = 600.0
_PROPAGATION_BUDGET_S = 120.0

# In the "trial" phase the rule's function files its own NON_COMPLIANT verdict with TestMode under the
# token Config handed it, then the account's COMPLIANT verdict for real; in "live" it files both.
_FUNCTION_SOURCE = '''
import datetime
import json
import time

import boto3
from botocore.exceptions import ClientError

_cfg = boto3.client("config")


def _put(**request):
    """PutEvaluations, waiting out a new execution role's propagation (5 attempts at most)."""
    for attempt in range(5):
        try:
            return _cfg.put_evaluations(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 4:
                raise
        time.sleep(3)


def _row(rtype, rid, compliance, note):
    return {"ComplianceResourceType": rtype, "ComplianceResourceId": rid,
            "ComplianceType": compliance, "Annotation": note,
            "OrderingTimestamp": datetime.datetime.now(datetime.timezone.utc)}


def handler(event, context):
    phase = json.loads(event.get("ruleParameters") or "{}").get("phase", "")
    own = _row("AWS::Lambda::Function", context.function_name, "NON_COMPLIANT", phase)
    if phase == "trial":
        answer = _put(Evaluations=[own], ResultToken=event["resultToken"], TestMode=True)
        failed = len(answer.get("FailedEvaluations", []))
        rows = []
    else:
        failed = 0
        rows = [own]
    note = json.dumps({"p": phase, "f": failed}, separators=(",", ":"))
    rows.append(_row("AWS::::Account", event["accountId"], "COMPLIANT", note))
    _put(Evaluations=rows, ResultToken=event["resultToken"])
    return phase
'''


def _teardown(undo, *not_found: str):
    """A cleanup that ends quietly only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_codes(call, codes, budget_s):
    """Call until it stops answering one of ``codes`` (propagation), at most 10 attempts."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in codes or attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("ten attempts neither returned nor raised")


def _set_aside_recording(ctx, cfg) -> None:
    """One customer recorder and channel per Region: park what is there and put it back last."""
    held = [r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
            if not r.get("servicePrincipal")]
    was_on = {s["name"] for s in cfg.describe_configuration_recorder_status()[
        "ConfigurationRecordersStatus"] if s.get("recording")}
    held_channels = cfg.describe_delivery_channels()["DeliveryChannels"]

    def put_back() -> None:
        for rec in held:
            cfg.put_configuration_recorder(ConfigurationRecorder={
                k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec})
        for chan in held_channels:
            cfg.put_delivery_channel(DeliveryChannel=chan)
        for rec in held:
            if rec["name"] in was_on:
                cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"])

    ctx.on_cleanup(put_back)
    for rec in held:
        cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"])
    for chan in held_channels:
        cfg.delete_delivery_channel(DeliveryChannelName=chan["name"])
    for rec in held:
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])


def _drop_bucket(s3, bucket) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _new_role(ctx, iam, name, principal, statements) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="own", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _recording(ctx, cfg, iam, s3, stem) -> None:
    """A running recorder of Lambda functions that delivers to a bucket of the check's own."""
    bucket = ctx.unique_name(f"{stem}-dlv").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    logs_arn = f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*"
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
         "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}",
         "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}}},
        {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": logs_arn,
         "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account,
                                        "s3:x-amz-acl": "bucket-owner-full-control"}}},
    ]}))
    role = _new_role(ctx, iam, ctx.unique_name(f"{stem}-rec"), "config.amazonaws.com", [
        {"Effect": "Allow", "Action": ["lambda:GetFunction", "lambda:GetPolicy",
                                       "lambda:ListFunctions", "lambda:ListTags",
                                       "lambda:GetFunctionConfiguration"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": logs_arn},
    ])
    recorder = ctx.unique_name(f"{stem}-recorder")
    _retry_codes(lambda: cfg.put_configuration_recorder(ConfigurationRecorder={
        "name": recorder, "roleARN": role,
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                           "resourceTypes": ["AWS::Lambda::Function"]},
    }), ("InsufficientPermissionsException", "InvalidRoleException"), _PROPAGATION_BUDGET_S)
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))
    channel = ctx.unique_name(f"{stem}-chan")
    _retry_codes(lambda: cfg.put_delivery_channel(DeliveryChannel={
        "name": channel, "s3BucketName": bucket}),
        ("InsufficientDeliveryPolicyException", "NoSuchBucketException"), _PROPAGATION_BUDGET_S)
    ctx.on_cleanup(_teardown(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
                             "NoSuchDeliveryChannelException"))
    cfg.start_configuration_recorder(ConfigurationRecorderName=recorder)
    ctx.on_cleanup(_teardown(
        lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete the function's log group until several reads in a row find it gone."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _rule_function(ctx, lam, iam, logs, stem) -> str:
    """The rule's function, which Config in this account may invoke; returns its ARN."""
    role = _new_role(ctx, iam, ctx.unique_name(f"{stem}-fn"), "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"},
    ])
    name = ctx.unique_name(f"{stem}-fn")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("index.py", _FUNCTION_SOURCE)
    arn = _retry_codes(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
        Code={"ZipFile": zipped.getvalue()}, Timeout=60, Tags={"sim2real": CHECK},
    ), ("InvalidParameterValueException",), _PROPAGATION_BUDGET_S)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=name, StatementId="config-rule-invoke",
                       Action="lambda:InvokeFunction", Principal="config.amazonaws.com",
                       SourceAccount=ctx.account)
    return arn


def _remove_rule(ctx, cfg, name) -> None:
    """Delete the rule and wait until it no longer lists, so no evaluation outlives the function."""
    for attempt in range(10):
        try:
            cfg.delete_config_rule(ConfigRuleName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 15.0))
    deadline = time.monotonic() + min(240.0, ctx.time_left() or 240.0)
    while time.monotonic() < deadline:
        try:
            cfg.describe_config_rules(ConfigRuleNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"config rule {name!r} still lists after its delete")


def _rule_results(cfg, rule) -> list:
    rows = []
    for page in cfg.get_paginator("get_compliance_details_by_config_rule").paginate(
            ConfigRuleName=rule):
        rows.extend(page["EvaluationResults"])
    return rows


def _wait_for(ctx, what, read, ready):
    """Read until ``ready(value)``; raise naming ``what`` and the last read when time runs out."""
    left = ctx.time_left()
    left = _FIRST_RUN_BUDGET_S + 120.0 if left is None else left
    budget = max(30.0, min(_FIRST_RUN_BUDGET_S, left - 150.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget:.0f}s; last read {value!r}"[:900])
        time.sleep(2.0)


def _keyed(rows) -> list:
    return sorted((r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ResourceType"],
                   r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ResourceId"],
                   r["ComplianceType"], r.get("Annotation")) for r in rows)


def _phase(cfg, rule, fn_arn, phase) -> None:
    _retry_codes(lambda: cfg.put_config_rule(ConfigRule={
        "ConfigRuleName": rule,
        "Source": {"Owner": "CUSTOM_LAMBDA", "SourceIdentifier": fn_arn,
                   "SourceDetails": [{"EventSource": "aws.config",
                                      "MessageType": "ScheduledNotification",
                                      "MaximumExecutionFrequency": "TwentyFour_Hours"}]},
        "InputParameters": json.dumps({"phase": phase}),
    }), ("InsufficientPermissionsException",), _PROPAGATION_BUDGET_S)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A rule's function that files a verdict with TestMode under its event's live result token leaves
    the rule without it; re-run by StartConfigRulesEvaluation, the same verdict filed for real lands.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_PutEvaluations.html
    """
    cfg = ctx.client("config")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    stem = "sim2real-xsvc-tstm"

    _set_aside_recording(ctx, cfg)
    _recording(ctx, cfg, iam, s3, stem)
    fn_arn = _rule_function(ctx, lam, iam, logs, stem)
    assert re.fullmatch(rf"arn:[^:]+:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{stem}-fn.+",
                        fn_arn), (f"CreateFunction answered an ARN of unexpected form: {fn_arn!r}")
    fn_name = fn_arn.rsplit(":", 1)[1]
    trial = json.dumps({"p": "trial", "f": 0}, separators=(",", ":"))
    live = json.dumps({"p": "live", "f": 0}, separators=(",", ":"))

    rule = ctx.unique_name(f"{stem}-rule")
    ctx.on_cleanup(lambda: _remove_rule(ctx, cfg, rule))
    _phase(cfg, rule, fn_arn, "trial")

    rows = _wait_for(ctx, "the trial run's account verdict", lambda: _rule_results(cfg, rule),
                     lambda got: any(r.get("Annotation") == trial for r in got))
    # The account verdict is filed after the TestMode call, so the test verdict had its chance.
    assert _keyed(rows) == [("AWS::::Account", ctx.account, "COMPLIANT", trial)], (
        f"after the trial run the rule holds {_keyed(rows)!r}; expected only the account's "
        f"COMPLIANT verdict and nothing from the TestMode call")
    by_fn = cfg.get_compliance_details_by_resource(
        ResourceType="AWS::Lambda::Function", ResourceId=fn_name)["EvaluationResults"]
    mine = [r for r in by_fn if r["EvaluationResultIdentifier"]["EvaluationResultQualifier"][
        "ConfigRuleName"] == rule]
    assert mine == [], f"the function holds results from the TestMode call: {_keyed(mine)!r}"

    _phase(cfg, rule, fn_arn, "live")
    _retry_codes(lambda: cfg.start_config_rules_evaluation(ConfigRuleNames=[rule]),
                 ("ResourceInUseException", "LimitExceededException"), _PROPAGATION_BUDGET_S)
    rows = _wait_for(ctx, "the live run's verdicts", lambda: _rule_results(cfg, rule),
                     lambda got: len(got) == 2 and all(r.get("Annotation") != trial for r in got))
    assert _keyed(rows) == sorted([("AWS::::Account", ctx.account, "COMPLIANT", live),
                                   ("AWS::Lambda::Function", fn_name, "NON_COMPLIANT", "live")]), (
        f"after the live run the rule holds {_keyed(rows)!r}; expected the function NON_COMPLIANT "
        f"and the account COMPLIANT, both from the live run")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
