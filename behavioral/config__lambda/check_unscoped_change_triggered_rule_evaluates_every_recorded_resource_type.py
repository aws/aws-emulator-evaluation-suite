"""unscoped-change-triggered-rule-evaluates-every-recorded-resource-type."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unscoped-change-triggered-rule-evaluates-every-recorded-resource-type"
GROUP = "e2e"
SERVICES = ["config", "lambda"]

# A started recorder takes minutes to discover what already exists, and a new rule's first
# evaluations follow within minutes of PutConfigRule.
_DISCOVERY_BUDGET_S = 600.0
_EVALUATION_BUDGET_S = 600.0
# A new role or invoke grant is refused for a short while after it is made.
_PROPAGATION_BUDGET_S = 120.0

# The function answers every configuration item Config pushes; it files a verdict only for an
# item whose name starts with the prefix in its parameters, noting the rule that asked.
_EVALUATOR = '''
import datetime
import json

import boto3

config = boto3.client("config")


def handler(event, context):
    prefix = json.loads(event["ruleParameters"])["prefix"]
    item = json.loads(event["invokingEvent"]).get("configurationItem") or {}
    label = item.get("resourceName") or item.get("resourceId") or ""
    if not label.startswith(prefix):
        return {"filed": False}
    config.put_evaluations(
        ResultToken=event["resultToken"],
        Evaluations=[{
            "ComplianceResourceType": item["resourceType"],
            "ComplianceResourceId": item["resourceId"],
            "ComplianceType": "COMPLIANT",
            "Annotation": event["configRuleName"][:256],
            "OrderingTimestamp": datetime.datetime.now(datetime.timezone.utc),
        }],
    )
    return {"filed": True}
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _with_propagation(call, codes):
    """Run ``call``, retrying only the given codes with backoff, at most ten attempts."""
    deadline = time.monotonic() + _PROPAGATION_BUDGET_S
    pause = 2.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if (exc.response["Error"]["Code"] not in codes or attempt == 9
                    or time.monotonic() > deadline):
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("ten attempts made without a result")


def _wait_for(ctx, what, read, ready, budget_s):
    """Read until ``ready(value)``; raise naming ``what`` and the last value on timeout."""
    left = ctx.time_left()
    left = budget_s + 180.0 if left is None else left
    cap = max(5.0, min(budget_s, left - 180.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {cap:.0f}s; last read {value!r}"[:900])
        time.sleep(2.0)


def _set_aside_recorder(ctx, cfg) -> None:
    """One recorder and one delivery channel per Region: remove any present, restore them last."""
    held = [r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
            if not r.get("servicePrincipal")]
    recording = {s["name"] for s in cfg.describe_configuration_recorder_status()[
        "ConfigurationRecordersStatus"] if s.get("recording")}
    channels = cfg.describe_delivery_channels()["DeliveryChannels"]

    def put_back() -> None:
        for rec in held:
            cfg.put_configuration_recorder(ConfigurationRecorder={
                k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec})
        for ch in channels:
            cfg.put_delivery_channel(DeliveryChannel=ch)
        for rec in held:
            if rec["name"] in recording:
                cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"])

    ctx.on_cleanup(put_back)
    for rec in held:
        cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"])
    for ch in channels:
        cfg.delete_delivery_channel(DeliveryChannelName=ch["name"])
    for rec in held:
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])


def _drop_bucket(s3, bucket) -> None:
    """Empty and delete a bucket, emptying again if a late delivery lands in between."""
    for attempt in range(5):
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 4:
                raise
        time.sleep(2.0 * (attempt + 1))


def _bucket(ctx, s3, name) -> None:
    request = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region != "us-east-1":
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _service_role(ctx, iam, name, principal, statements) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def remove() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="permissions", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _recording(ctx, cfg, iam, s3, tag) -> None:
    """A started recorder of every regional type, delivering to a bucket of the check's own."""
    # The delivery bucket's name lacks the subject prefix, so the function files no verdict on it.
    delivery = tag.replace("-uns", "-dlv", 1)
    _bucket(ctx, s3, delivery)
    s3.put_bucket_policy(Bucket=delivery, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": f"arn:aws:s3:::{delivery}",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}}},
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{delivery}/AWSLogs/{ctx.account}/*",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))
    role_arn = _service_role(ctx, iam, f"{tag}-rec", "config.amazonaws.com", [
        {"Effect": "Allow", "Resource": "*",
         "Action": ["lambda:Get*", "lambda:List*", "s3:Get*", "s3:ListAllMyBuckets",
                    "s3:ListBucket"]},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{delivery}/AWSLogs/{ctx.account}/*"},
    ])
    recorder = f"{tag}-recorder"
    _with_propagation(lambda: cfg.put_configuration_recorder(ConfigurationRecorder={
        "name": recorder, "roleARN": role_arn,
        "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": False},
    }), ("InsufficientPermissionsException", "InvalidRoleException"))
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))
    channel = f"{tag}-channel"
    _with_propagation(lambda: cfg.put_delivery_channel(DeliveryChannel={
        "name": channel, "s3BucketName": delivery}),
        ("InsufficientDeliveryPolicyException", "NoSuchBucketException"))
    ctx.on_cleanup(_teardown(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
                             "NoSuchDeliveryChannelException"))
    cfg.start_configuration_recorder(ConfigurationRecorderName=recorder)
    ctx.on_cleanup(_teardown(
        lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))


def _discovered(cfg, rtype, rid) -> dict:
    """The recorder's listing of the check's own resource, with the recorder's last status."""
    rows = cfg.list_discovered_resources(resourceType=rtype, resourceIds=[rid])[
        "resourceIdentifiers"]
    status = [(s.get("lastStatus"), s.get("lastErrorCode")) for s in
              cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]]
    return {"listed": [(r["resourceType"], r["resourceId"]) for r in rows], "recorder": status}


def _rule_results(cfg, rule) -> dict:
    by_resource = {}
    for page in cfg.get_paginator("get_compliance_details_by_config_rule").paginate(
            ConfigRuleName=rule):
        for r in page["EvaluationResults"]:
            q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            by_resource[(q["ResourceType"], q["ResourceId"])] = r
    return by_resource


def _remove_rule(ctx, cfg, name) -> None:
    """Delete the rule, waiting out an evaluation in flight, then until it no longer lists."""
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
    raise AssertionError(f"rule {name!r} still described after its delete")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data", "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A change-triggered custom Lambda rule with no scope has its function invoked for recorded
    resources of every type: one rule's results hold verdicts for both a function and a bucket.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_Scope.html
    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_develop-rules_lambda-functions.html
    """
    cfg = ctx.client("config")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    tag = ctx.unique_name("sim2real-xsvc-uns").lower()
    fn_type, bucket_type = "AWS::Lambda::Function", "AWS::S3::Bucket"

    _set_aside_recorder(ctx, cfg)
    _recording(ctx, cfg, iam, s3, tag)

    fn_role = _service_role(ctx, iam, f"{tag}-fn", "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"}])
    fn = f"{tag}-eval"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _EVALUATOR)
    fn_arn = _with_propagation(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=fn_role, Handler="index.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=30, Tags={"sim2real": CHECK},
    ), ("InvalidParameterValueException",))["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}",
        fn_arn), f"CreateFunction returned ARN {fn_arn!r}"
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=fn, StatementId="config-rules", Action="lambda:InvokeFunction",
                       Principal="config.amazonaws.com", SourceAccount=ctx.account)

    subject = f"{tag}-subject"
    _bucket(ctx, s3, subject)
    for rtype, name in ((fn_type, fn), (bucket_type, subject)):
        _wait_for(ctx, f"{rtype} {name} in ListDiscoveredResources",
                  lambda t=rtype, n=name: _discovered(cfg, t, n),
                  lambda seen, t=rtype, n=name: (t, n) in seen["listed"], _DISCOVERY_BUDGET_S)

    rule = f"{tag}-rule"
    ctx.on_cleanup(lambda: _remove_rule(ctx, cfg, rule))
    _with_propagation(lambda: cfg.put_config_rule(ConfigRule={
        "ConfigRuleName": rule,
        "Source": {"Owner": "CUSTOM_LAMBDA", "SourceIdentifier": fn_arn,
                   "SourceDetails": [{"EventSource": "aws.config",
                                      "MessageType": "ConfigurationItemChangeNotification"}]},
        "InputParameters": json.dumps({"prefix": tag}),
    }), ("InsufficientPermissionsException",))
    described = cfg.describe_config_rules(ConfigRuleNames=[rule])["ConfigRules"]
    assert len(described) == 1 and not described[0].get("Scope", {}).get("ComplianceResourceTypes"), (
        f"the rule was put with no scope; DescribeConfigRules shows "
        f"{[d.get('Scope') for d in described]!r}")

    own = {(fn_type, fn), (bucket_type, subject)}
    results = _wait_for(ctx, "the rule's verdicts on the function and the bucket",
                        lambda: _rule_results(cfg, rule), lambda rows: own <= set(rows),
                        _EVALUATION_BUDGET_S)
    for key in sorted(own):
        row = results[key]
        assert (row["ComplianceType"], row.get("Annotation")) == ("COMPLIANT", rule), (
            f"the {key[0]} verdict is {row['ComplianceType']!r} noted {row.get('Annotation')!r}; "
            f"expected COMPLIANT noted with the rule's own name")
    stray = sorted(k[0] for k in results if k[1].startswith(tag) and k not in own)
    assert stray == [], f"the rule holds verdicts for resources the check never made: {stray!r}"

    by_bucket = {r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"]
                 for r in cfg.get_compliance_details_by_resource(
                     ResourceType=bucket_type, ResourceId=subject)["EvaluationResults"]}
    assert rule in by_bucket, (
        f"the bucket's own compliance details name {len(by_bucket)} rule(s), none of them the "
        f"unscoped rule that evaluated it")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
