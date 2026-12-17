"""evaluation-lands-only-under-the-rule-whose-result-token-carried-it."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluation-lands-only-under-the-rule-whose-result-token-carried-it"
GROUP = "e2e"
SERVICES = ["config", "lambda"]

# A new periodic rule is first evaluated a minute or two after it turns ACTIVE.
_EVALUATION_BUDGET_S = 600.0
_SETUP_RETRY_BUDGET_S = 120.0

# The evaluator reports what Config handed it: its parsed ruleParameters, the message type and
# the rule name, as the annotation of one account-level evaluation sent with the event's token.
_EVALUATOR = '''
import datetime
import json

import boto3

_config = boto3.client("config")


def handler(event, context):
    invoking = json.loads(event["invokingEvent"])
    params = json.loads(event.get("ruleParameters") or "{}")
    note = json.dumps(
        {"params": params, "type": invoking.get("messageType"), "rule": event.get("configRuleName")},
        sort_keys=True, separators=(",", ":"),
    )
    _config.put_evaluations(
        Evaluations=[{
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": event["accountId"],
            "ComplianceType": "COMPLIANT",
            "Annotation": note[:256],
            "OrderingTimestamp": datetime.datetime.now(datetime.timezone.utc),
        }],
        ResultToken=event["resultToken"],
    )
    return {"delivered": True}
'''

def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_accepted(call, retry_codes, budget_s):
    """Retry ``call`` while it answers one of ``retry_codes`` (IAM propagation), at most 10 tries."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if (exc.response["Error"]["Code"] not in retry_codes or attempt == 9
                    or time.monotonic() > deadline):
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
    raise AssertionError("unreachable: the tenth attempt returns or raises")


def _hold_config_singletons(ctx, cfg) -> None:
    """A Region holds one recorder and one delivery channel: set aside any found, restore them last."""
    recorders = [r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
                 if not r.get("servicePrincipal")]
    running = {s["name"] for s in cfg.describe_configuration_recorder_status()[
        "ConfigurationRecordersStatus"] if s.get("recording")}
    channels = cfg.describe_delivery_channels()["DeliveryChannels"]

    def restore() -> None:
        for rec in recorders:
            body = {k: v for k, v in rec.items() if k in ("name", "roleARN", "recordingGroup",
                                                          "recordingMode")}
            cfg.put_configuration_recorder(ConfigurationRecorder=body)
        for ch in channels:
            cfg.put_delivery_channel(DeliveryChannel=ch)
        for rec in recorders:
            if rec["name"] in running:
                cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"])

    ctx.on_cleanup(restore)
    for rec in recorders:
        cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"])
    for ch in channels:
        cfg.delete_delivery_channel(DeliveryChannelName=ch["name"])
    for rec in recorders:
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])


def _empty_and_delete_bucket(s3, bucket) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delivery_bucket(ctx, s3, bucket) -> None:
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}}},
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))


def _role(ctx, iam, name, service, statements) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def delete_role() -> None:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(delete_role, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _start_recorder(ctx, cfg, iam, s3, prefix, reads) -> str:
    """A started recorder of every regional type, delivering to the check's own bucket, returned."""
    bucket = ctx.unique_name(f"{prefix}-cfg")
    _delivery_bucket(ctx, s3, bucket)
    role_arn = _role(ctx, iam, ctx.unique_name(f"{prefix}-rec"), "config.amazonaws.com", [
        {"Effect": "Allow", "Action": reads, "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*"},
    ])
    recorder = ctx.unique_name(f"{prefix}-recorder")
    _until_accepted(lambda: cfg.put_configuration_recorder(ConfigurationRecorder={
        "name": recorder, "roleARN": role_arn,
        # A recorder limited to listed resource types can report success yet record nothing.
        "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": False},
    }), ("InsufficientPermissionsException", "InvalidRoleException"), _SETUP_RETRY_BUDGET_S)
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))
    channel = ctx.unique_name(f"{prefix}-channel")
    _until_accepted(lambda: cfg.put_delivery_channel(DeliveryChannel={
        "name": channel, "s3BucketName": bucket}),
        ("InsufficientDeliveryPolicyException", "NoSuchBucketException"), _SETUP_RETRY_BUDGET_S)
    ctx.on_cleanup(_teardown(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
                             "NoSuchDeliveryChannelException"))
    cfg.start_configuration_recorder(ConfigurationRecorderName=recorder)
    ctx.on_cleanup(_teardown(
        lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))
    return bucket


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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


def _evaluator(ctx, lam, iam, logs, prefix, source, actions) -> str:
    """The evaluator function, invokable by Config from this account only; returns its ARN."""
    role_arn = _role(ctx, iam, ctx.unique_name(f"{prefix}-fn"), "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": actions, "Resource": "*"},
    ])
    fn = ctx.unique_name(f"{prefix}-eval")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", source)
    fn_arn = _until_accepted(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="index.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
    ), ("InvalidParameterValueException",), _SETUP_RETRY_BUDGET_S)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=fn, StatementId="config-invoke", Action="lambda:InvokeFunction",
                       Principal="config.amazonaws.com", SourceAccount=ctx.account)
    return fn_arn


def _delete_rule(ctx, cfg, name) -> None:
    """Delete the rule and wait until it is gone, so its evaluator outlives every evaluation."""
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
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    deadline = time.monotonic() + min(300.0, ctx.time_left() or 300.0)
    while time.monotonic() < deadline:
        try:
            cfg.describe_config_rules(ConfigRuleNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"config rule {name!r} still listed after its delete")


def _put_rule(cfg, name, fn_arn, params) -> None:
    rule = {
        "ConfigRuleName": name,
        "Source": {"Owner": "CUSTOM_LAMBDA", "SourceIdentifier": fn_arn,
                   "SourceDetails": [{"EventSource": "aws.config",
                                      "MessageType": "ScheduledNotification",
                                      "MaximumExecutionFrequency": "TwentyFour_Hours"}]},
        "InputParameters": json.dumps(params),
    }
    _until_accepted(lambda: cfg.put_config_rule(ConfigRule=rule),
                    ("InsufficientPermissionsException",), _SETUP_RETRY_BUDGET_S)


def _results(cfg, rule) -> list:
    out = []
    for page in cfg.get_paginator("get_compliance_details_by_config_rule").paginate(
            ConfigRuleName=rule):
        out.extend(page["EvaluationResults"])
    return out


def _poll(ctx, what, read, done):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    budget = min(_EVALUATION_BUDGET_S, (ctx.time_left() or _EVALUATION_BUDGET_S) - 120.0)
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget:.0f}s; last read: {value!r}"[:900])
        time.sleep(2.0)


def _qualifier(result) -> tuple:
    q = result["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
    return q["ResourceType"], q["ResourceId"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data", "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """Two custom rules backed by one function each hold only the evaluation sent with their own
    event's result token, so the token alone files a PutEvaluations result under its rule.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_develop-rules_lambda-functions.html
    """
    cfg = ctx.client("config")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    prefix = "sim2real-xsvc-tok"

    _hold_config_singletons(ctx, cfg)
    _start_recorder(ctx, cfg, iam, s3, prefix, ["lambda:Get*", "lambda:List*"])
    fn_arn = _evaluator(ctx, lam, iam, logs, prefix, _EVALUATOR, ["config:PutEvaluations"])

    markers = {}
    created = time.monotonic()
    for side in ("east", "west"):
        rule = ctx.unique_name(f"{prefix}-{side}")
        markers[rule] = ctx.unique_name(side)
        _put_rule(cfg, rule, fn_arn, {"marker": markers[rule]})
        ctx.on_cleanup(lambda r=rule: _delete_rule(ctx, cfg, r))

    def _markers_seen(by_rule) -> bool:
        return all(any(json.loads(r.get("Annotation") or "{}").get("params") == {"marker": m}
                       for r in by_rule[rule]) for rule, m in markers.items())

    _poll(ctx, "each rule's own evaluation under both rules",
          lambda: {r: _results(cfg, r) for r in markers}, _markers_seen)
    latency = time.monotonic() - created

    # Absence window chosen by the check: a row misfiled under the sibling rule may land after
    # the rule's own one, so every read over three times the measured filing latency must hold
    # exactly the rule's own evaluation.
    window = max(3.0 * latency, 10.0)
    if (ctx.time_left() or window + 300.0) < window + 300.0:
        raise AssertionError(f"{window:.0f}s absence window does not fit the time left")
    hold_until = time.monotonic() + window
    while True:
        for rule, marker in markers.items():
            rows = _results(cfg, rule)
            assert [_qualifier(r) for r in rows] == [("AWS::::Account", ctx.account)], (
                f"a rule holds results for {[_qualifier(r)[0] for r in rows]!r}, expected exactly "
                f"one AWS::::Account result for the rule's own account")
            note = json.loads(rows[0]["Annotation"])
            assert note["params"] == {"marker": marker} and note["rule"] == rule, (
                f"a rule holds an evaluation made from another rule's event: annotation {note!r}, "
                f"expected its own marker {marker!r}")
        if time.monotonic() >= hold_until:
            break
        time.sleep(max(5.0, window / 10.0))

    summary = {
        s["ConfigRuleName"]: s["Compliance"]["ComplianceType"]
        for s in cfg.describe_compliance_by_config_rule(
            ConfigRuleNames=list(markers))["ComplianceByConfigRules"]
    }
    assert summary == {rule: "COMPLIANT" for rule in markers}, (
        f"DescribeComplianceByConfigRule gave {sorted(summary.values())!r} for the two rules, "
        f"expected COMPLIANT for each")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
