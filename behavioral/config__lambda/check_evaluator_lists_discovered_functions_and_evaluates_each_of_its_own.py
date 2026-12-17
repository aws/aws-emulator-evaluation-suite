"""evaluator-lists-discovered-functions-and-evaluates-each-of-its-own."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluator-lists-discovered-functions-and-evaluates-each-of-its-own"
GROUP = "e2e"
SERVICES = ["config", "lambda"]

# A started recorder discovers existing resources within minutes; a new periodic rule
# is first evaluated a minute or two later.
_EVALUATION_BUDGET_S = 600.0
_SETUP_RETRY_BUDGET_S = 120.0
_DISCOVERY_BUDGET_S = 600.0

# On each periodic run the evaluator pages through ListDiscoveredResources for the type in its
# parameters and files one evaluation per listed resource whose name carries this run's prefix.
_EVALUATOR = '''
import datetime
import json

import boto3

_config = boto3.client("config")


def handler(event, context):
    params = json.loads(event["ruleParameters"])
    mine, token = [], None
    while True:
        kwargs = {"resourceType": params["type"]}
        if token:
            kwargs["nextToken"] = token
        page = _config.list_discovered_resources(**kwargs)
        mine += [r for r in page["resourceIdentifiers"]
                 if r.get("resourceName", "").startswith(params["prefix"])]
        token = page.get("nextToken")
        if not token:
            break
    now = datetime.datetime.now(datetime.timezone.utc)
    evaluations = [{
        "ComplianceResourceType": r["resourceType"],
        "ComplianceResourceId": r["resourceId"],
        "ComplianceType": "COMPLIANT",
        "Annotation": r["resourceName"][:256],
        "OrderingTimestamp": now,
    } for r in mine]
    evaluations.append({
        "ComplianceResourceType": "AWS::::Account",
        "ComplianceResourceId": event["accountId"],
        "ComplianceType": "COMPLIANT",
        "Annotation": json.dumps({"listed": len(mine)}),
        "OrderingTimestamp": now,
    })
    _config.put_evaluations(Evaluations=evaluations[:100], ResultToken=event["resultToken"])
    return {"listed": len(mine)}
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


def _evaluator(ctx, lam, iam, logs, prefix, source, actions, name=None) -> str:
    """The evaluator function, invokable by Config from this account only; returns its ARN."""
    role_arn = _role(ctx, iam, ctx.unique_name(f"{prefix}-fn"), "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": actions, "Resource": "*"},
    ])
    fn = name or ctx.unique_name(f"{prefix}-eval")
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


def _discovered(ctx, cfg, rtype, rid) -> dict:
    """Poll ListDiscoveredResources until the recorder lists ``rid`` of ``rtype``."""
    budget = min(_DISCOVERY_BUDGET_S, (ctx.time_left() or _DISCOVERY_BUDGET_S) - 300.0)
    deadline = time.monotonic() + budget
    while True:
        found = cfg.list_discovered_resources(resourceType=rtype, resourceIds=[rid])[
            "resourceIdentifiers"]
        if found:
            return found[0]
        if time.monotonic() > deadline:
            status = [(s.get("lastStatus"), s.get("lastErrorCode"))
                      for s in cfg.describe_configuration_recorder_status()[
                          "ConfigurationRecordersStatus"]]
            raise AssertionError(f"the recorder did not list the check's own {rtype} in "
                                 f"{budget:.0f}s; recorder status (last, error): {status!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api",
      "plane:data", "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """A rule's function that calls ListDiscoveredResources receives the identifiers of the recorded
    functions of that type, and the evaluations it files from them land under the rule.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_develop-rules_lambda-functions.html
    """
    cfg = ctx.client("config")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    tag = ctx.unique_name("sim2real-xsvc-lst-")
    fn_type = "AWS::Lambda::Function"

    _hold_config_singletons(ctx, cfg)
    _start_recorder(ctx, cfg, iam, s3, tag, ["lambda:Get*", "lambda:List*"])
    actions = ["config:PutEvaluations", "config:ListDiscoveredResources"]
    fn_arn = _evaluator(ctx, lam, iam, logs, tag, _EVALUATOR, actions)
    subject = f"{tag}-subject"
    _evaluator(ctx, lam, iam, logs, tag, _EVALUATOR, actions, name=subject)
    evaluator = fn_arn.rsplit(":", 1)[-1]
    for name in (evaluator, subject):
        listed = _discovered(ctx, cfg, fn_type, name)
        assert (listed["resourceType"], listed["resourceName"]) == (fn_type, name), (
            f"ListDiscoveredResources listed {listed!r} for the check's own function")

    rule = ctx.unique_name(f"{tag}-rule")
    _put_rule(cfg, rule, fn_arn, {"type": fn_type, "prefix": tag})
    ctx.on_cleanup(lambda: _delete_rule(ctx, cfg, rule))

    own = {(fn_type, evaluator), (fn_type, subject)}
    rows = _poll(ctx, "evaluations of both of the check's functions",
                 lambda: _results(cfg, rule), lambda rows: own <= {_qualifier(r) for r in rows})
    by_resource = {_qualifier(r): r for r in rows}
    assert set(by_resource) == own | {("AWS::::Account", ctx.account)}, (
        f"the rule holds results for {sorted(k[0] for k in by_resource)!r}, expected the two "
        f"functions and the account")
    for rtype, name in own:
        assert by_resource[(rtype, name)]["Annotation"] == name, (
            f"the evaluation of a function carries annotation "
            f"{by_resource[(rtype, name)].get('Annotation')!r}, expected its listed resourceName")
    summary = json.loads(by_resource[("AWS::::Account", ctx.account)]["Annotation"])
    assert summary == {"listed": 2}, (
        f"the function listed {summary!r} of the check's own functions, expected exactly 2")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
