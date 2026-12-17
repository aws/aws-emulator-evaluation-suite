"""compliance-details-by-resource-carry-the-full-evaluation-result-identity."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "compliance-details-by-resource-carry-the-full-evaluation-result-identity"
GROUP = "compliance-results"
SERVICES = ["config"]

_TAGS = [{"Key": "sim2real", "Value": "compliance-details-shape"}]

# The evaluator grades the account NON_COMPLIANT, stamped with the ordering time and the
# annotation its rule parameters name.
_HANDLER = """
import json
import boto3

def handler(event, context):
    wanted = json.loads(event["ruleParameters"])
    boto3.client("config").put_evaluations(
        Evaluations=[{
            "ComplianceResourceType": "AWS::::Account",
            "ComplianceResourceId": event["accountId"],
            "ComplianceType": "NON_COMPLIANT",
            "Annotation": wanted["note"],
            "OrderingTimestamp": wanted["at"],
        }],
        ResultToken=event["resultToken"],
    )
"""


def _trust(service):
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
            ],
        }
    )


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_on(code, call):
    """Retry ``call`` while it answers ``code``, the shape a role IAM has not propagated gets."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))


def _wait_for(ctx, read, done, what, budget_s):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {cap:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _reap_log_group(logs, name, *, reads=3, budget_s=60.0):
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(2.0)


def _empty_bucket(s3, bucket):
    """Delete every object version in ``bucket`` so the bucket itself can go."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _set_aside_existing_recorder(ctx, cfg):
    """One customer recorder per Region: put any existing one (and its channels) aside, restored after."""
    found = [
        r
        for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    if not found:
        return
    prior = found[0]
    status = cfg.describe_configuration_recorder_status(
        ConfigurationRecorderNames=[prior["name"]]
    )["ConfigurationRecordersStatus"][0]
    channels = cfg.describe_delivery_channels()["DeliveryChannels"]
    body = {k: prior[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in prior}

    def restore():
        cfg.put_configuration_recorder(ConfigurationRecorder=body)
        for channel in channels:
            cfg.put_delivery_channel(DeliveryChannel=channel)
        if status.get("recording"):
            cfg.start_configuration_recorder(ConfigurationRecorderName=body["name"])

    ctx.on_cleanup(restore)
    if status.get("recording"):
        cfg.stop_configuration_recorder(ConfigurationRecorderName=prior["name"])
    for channel in channels:
        cfg.delete_delivery_channel(DeliveryChannelName=channel["name"])
    cfg.delete_configuration_recorder(ConfigurationRecorderName=prior["name"])


def _recording_recorder(ctx, cfg, iam):
    """A started recorder of the check's own, delivering to its own bucket: rules run only then."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cfg-details-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    bucket_arn = f"arn:aws:s3:::{bucket}"
    role = ctx.unique_name("sim2real-cfg-details-rec-")[:64]
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust("config.amazonaws.com"), Tags=_TAGS)[
        "Role"
    ]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:ListBucket"], "Resource": bucket_arn},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{bucket_arn}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="deliver", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="deliver"), "NoSuchEntity")
    )
    name = ctx.unique_name("sim2real-cfg-details-rec-")
    recorder = {
        "name": name,
        "roleARN": arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::Config::ResourceCompliance"]},
    }
    _retry_on(
        "InvalidRoleException", lambda: cfg.put_configuration_recorder(ConfigurationRecorder=recorder)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
            "NoSuchConfigurationRecorderException",
        )
    )
    _retry_on(
        "InsufficientDeliveryPolicyException",
        lambda: cfg.put_delivery_channel(DeliveryChannel={"name": name, "s3BucketName": bucket}),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_delivery_channel(DeliveryChannelName=name),
            "NoSuchDeliveryChannelException",
        )
    )
    cfg.start_configuration_recorder(ConfigurationRecorderName=name)
    ctx.on_cleanup(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=name))


def _evaluator(ctx, iam):
    """The check's own evaluator function, which Config may invoke; returns its ARN."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-cfg-details-fn-")[:64]
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"), Tags=_TAGS
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    put_only = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="put-evaluations", PolicyDocument=json.dumps(put_only))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="put-evaluations"), "NoSuchEntity"
        )
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    fn = ctx.unique_name("sim2real-cfg-details-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    created = _retry_on(
        "InvalidParameterValueException",
        lambda: lam.create_function(
            FunctionName=fn,
            Runtime="python3.12",
            Role=role_arn,
            Handler="index.handler",
            Code={"ZipFile": buf.getvalue()},
            Timeout=30,
            Tags={"sim2real": "compliance-details-shape"},
        ),
    )
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=fn,
        StatementId="config-invoke",
        Action="lambda:InvokeFunction",
        Principal="config.amazonaws.com",
        SourceAccount=ctx.account,
    )
    return created["FunctionArn"]


def _rule(name, function_arn, parameters):
    return {
        "ConfigRuleName": name,
        "Source": {
            "Owner": "CUSTOM_LAMBDA",
            "SourceIdentifier": function_arn,
            "SourceDetails": [
                {
                    "EventSource": "aws.config",
                    "MessageType": "ScheduledNotification",
                    "MaximumExecutionFrequency": "TwentyFour_Hours",
                }
            ],
        },
        "InputParameters": json.dumps(parameters),
        "MaximumExecutionFrequency": "TwentyFour_Hours",
    }


def _details(cfg, account, **filters):
    """Every evaluation result GetComplianceDetailsByResource lists for the account."""
    found, token = [], None
    while True:
        page = cfg.get_compliance_details_by_resource(
            ResourceType="AWS::::Account", ResourceId=account, **filters, **({"NextToken": token} if token else {})
        )
        found.extend(page["EvaluationResults"])
        token = page.get("NextToken")
        if not token:
            return found


def _of_rule(results, rule):
    return [
        r for r in results if r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"] == rule
    ]


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:data",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """GetComplianceDetailsByResource lists a rule's result with its qualifier (type, id, rule), the
    OrderingTimestamp the evaluator chose, both recorded times and the verdict; a filter keeps it out.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_GetComplianceDetailsByResource.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    _set_aside_existing_recorder(ctx, cfg)
    _recording_recorder(ctx, cfg, iam)
    function_arn = _evaluator(ctx, iam)
    assert function_arn.startswith(f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:"), function_arn

    # A whole-second instant from the live clock, an hour back: a value no recording can carry.
    ordering = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=1)
    note = ctx.unique_name("graded-")
    rule = ctx.unique_name("sim2real-cfg-details-rule-")
    before = datetime.now(timezone.utc) - timedelta(minutes=5)
    _retry_on(
        "InsufficientPermissionsException",
        lambda: cfg.put_config_rule(
            ConfigRule=_rule(rule, function_arn, {"note": note, "at": ordering.isoformat()}), Tags=_TAGS
        ),
    )
    ctx.on_cleanup(
        _teardown(lambda: cfg.delete_config_rule(ConfigRuleName=rule), "NoSuchConfigRuleException")
    )

    mine = _wait_for(
        ctx,
        lambda: _of_rule(_details(cfg, ctx.account), rule),
        bool,
        f"a result of {rule} for the account",
        budget_s=360.0,
    )
    assert len(mine) == 1, f"the rule graded the account once, the resource lists {len(mine)} results: {mine!r}"
    result = mine[0]
    ident = result["EvaluationResultIdentifier"]
    qualifier = ident["EvaluationResultQualifier"]
    assert qualifier["ResourceType"] == "AWS::::Account", qualifier
    assert qualifier["ResourceId"] == ctx.account, (
        f"the qualifier names resource id of length {len(qualifier.get('ResourceId', ''))}, not this account"
    )
    assert ident["OrderingTimestamp"] == ordering, (
        f"OrderingTimestamp is {ident.get('OrderingTimestamp')!r}, the evaluator sent {ordering!r}"
    )
    assert result["ComplianceType"] == "NON_COMPLIANT", result
    assert result["Annotation"] == note, f"Annotation is {result.get('Annotation')!r}, expected {note!r}"
    after = datetime.now(timezone.utc) + timedelta(minutes=5)
    for field in ("ResultRecordedTime", "ConfigRuleInvokedTime"):
        stamp = result[field]
        assert isinstance(stamp, datetime) and before <= stamp <= after, (
            f"{field} is {stamp!r}, expected a time within this run ({before} to {after})"
        )

    flagged = _of_rule(_details(cfg, ctx.account, ComplianceTypes=["NON_COMPLIANT"]), rule)
    assert len(flagged) == 1, f"a NON_COMPLIANT filter lists {len(flagged)} results of the rule"
    passing = _of_rule(_details(cfg, ctx.account, ComplianceTypes=["COMPLIANT"]), rule)
    assert passing == [], f"a COMPLIANT filter still lists the NON_COMPLIANT result: {passing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
