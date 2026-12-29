"""config-bucket-logging-rule-marks-the-unlogged-bucket-non-compliant-and-the-logged-twin-compliant."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "config-bucket-logging-rule-marks-the-unlogged-bucket-non-compliant-and-the-logged-twin-compliant"
GROUP = "compliance"
SERVICES = ["config", "s3"]

_WAIT_BUDGET_S = 600
_SCENARIO = "config-bucket-logging-rule"


def _call(fn, attempts=8):
    """Config's control plane throttles small bursts; retry only ThrottlingException, with backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * (2**attempt), 20.0))
    raise AssertionError("unreachable")


def _cap(ctx, wanted_s):
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _wait_for(ctx, read, done, cap_s, what, interval_s=2.0):
    deadline = time.monotonic() + _cap(ctx, cap_s)
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not happen in time; last read {seen!r}")
        time.sleep(interval_s)


def _gone_ok(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _take_config_singletons(ctx, cfg):
    """A Region holds one customer recorder and one delivery channel: register a restore of what
    is there now, then clear it so this check's own pair can be created."""
    recorders = [
        r
        for r in _call(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    running = {
        s["name"]
        for s in _call(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
        if s.get("recording")
    }
    channels = _call(cfg.describe_delivery_channels)["DeliveryChannels"]

    def _put_back():
        for rec in recorders:
            body = {k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec}
            _call(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))
        for chan in channels:
            _call(lambda c=chan: cfg.put_delivery_channel(DeliveryChannel=c))
        for rec in recorders:
            if rec["name"] in running:
                _call(lambda n=rec["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n))

    ctx.on_cleanup(_put_back)
    for rec in recorders:
        if rec["name"] in running:
            _call(lambda n=rec["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for chan in channels:
        _call(lambda n=chan["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for rec in recorders:
        _call(lambda n=rec["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _empty_then_delete_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _own_bucket(ctx, s3, prefix):
    bucket = ctx.unique_name(prefix).lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _empty_then_delete_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _SCENARIO}]})
    return bucket


def _drop_role(iam, name):
    for undo in (
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="recorder-access"),
        lambda: iam.delete_role(RoleName=name),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _recorder_role(ctx, iam, statements):
    """A role Config assumes, with only the inline grants this check names."""
    name = ctx.unique_name("sim2real-xsvc-cfgrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="recorder-access",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    return arn


def _put_after_role_propagates(fn, codes, attempts=10):
    """A new role's grants reach Config late; retry the first call that uses them on its codes."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(3.0 * (1.6**attempt), 30.0))
    raise AssertionError("unreachable")


def _start_recording_buckets(ctx, cfg, s3, iam):
    """This check's own recorder for S3 buckets only, delivering to a bucket of its own."""
    account = ctx.account
    delivery = _own_bucket(ctx, s3, "sim2real-xsvc-cfgdlv-")
    role_arn = _recorder_role(
        ctx,
        iam,
        [
            {"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["config:PutEvaluations", "config:Get*", "config:Describe*", "config:BatchGet*"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{delivery}/AWSLogs/{account}/Config/*",
            },
        ],
    )
    recorder = ctx.unique_name("sim2real-xsvc-cfgrec-")
    _put_after_role_propagates(
        lambda: _call(
            lambda: cfg.put_configuration_recorder(
                ConfigurationRecorder={
                    "name": recorder,
                    "roleARN": role_arn,
                    "recordingGroup": {
                        "allSupported": False,
                        "includeGlobalResourceTypes": False,
                        "resourceTypes": ["AWS::S3::Bucket"],
                        "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
                    },
                }
            )
        ),
        ("InsufficientPermissionsException",),
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: _call(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder)),
            "NoSuchConfigurationRecorderException",
        )
    )
    channel = ctx.unique_name("sim2real-xsvc-cfgchan-")
    _put_after_role_propagates(
        lambda: _call(lambda: cfg.put_delivery_channel(DeliveryChannel={"name": channel, "s3BucketName": delivery})),
        ("InsufficientDeliveryPolicyException",),
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: _call(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel)),
            "NoSuchDeliveryChannelException",
        )
    )
    _call(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=recorder))
    ctx.on_cleanup(
        _gone_ok(
            lambda: _call(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder)),
            "NoSuchConfigurationRecorderException",
        )
    )


def _rule_names(cfg):
    names = set()
    for page in cfg.get_paginator("describe_config_rules").paginate():
        names.update(r["ConfigRuleName"] for r in page.get("ConfigRules", []))
    return names


def _drop_rule(ctx, cfg, rule):
    """DeleteConfigRule returns while the rule is still DELETING; wait until it no longer lists."""
    try:
        _call(lambda: cfg.delete_config_rule(ConfigRuleName=rule))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchConfigRuleException":
            raise
        return
    _wait_for(ctx, lambda: _call(lambda: _rule_names(cfg)), lambda names: rule not in names, 300,
              f"config rule {rule!r} leaves DescribeConfigRules", interval_s=2.0)


def _managed_rule(ctx, cfg, identifier, resource_type, parameters=None):
    rule = ctx.unique_name("sim2real-xsvc-cfgrule-")
    body = {
        "ConfigRuleName": rule,
        "Source": {"Owner": "AWS", "SourceIdentifier": identifier},
        "Scope": {"ComplianceResourceTypes": [resource_type]},
    }
    if parameters:
        body["InputParameters"] = json.dumps(parameters)
    _call(lambda: cfg.put_config_rule(ConfigRule=body, Tags=[{"Key": "sim2real", "Value": _SCENARIO}]))
    ctx.on_cleanup(lambda r=rule: _drop_rule(ctx, cfg, r))
    return rule


def _recorded(cfg, bucket):
    """True once Config holds a configuration item for the bucket."""
    try:
        items = cfg.get_resource_config_history(resourceType="AWS::S3::Bucket", resourceId=bucket, limit=1)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotDiscoveredException":
            return False
        raise
    return bool(items["configurationItems"])


def _recorder_state(cfg):
    return [
        {k: s.get(k) for k in ("name", "recording", "lastStatus", "lastErrorCode", "lastErrorMessage")}
        for s in cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    ]


def _verdict(cfg, rule, bucket):
    """The rule's ComplianceType for one bucket, or None while it has not evaluated it."""
    for page in cfg.get_paginator("get_compliance_details_by_config_rule").paginate(ConfigRuleName=rule):
        for result in page.get("EvaluationResults", []):
            qualifier = result["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            if qualifier.get("ResourceId") == bucket and qualifier.get("ResourceType") == "AWS::S3::Bucket":
                return result["ComplianceType"]
    return None


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """S3_BUCKET_LOGGING_ENABLED follows each bucket's own server access logging: a bucket without
    logging is NON_COMPLIANT while its twin logging to a target bucket is COMPLIANT.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/s3-bucket-logging-enabled.html
    """
    cfg = ctx.client("config")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    _take_config_singletons(ctx, cfg)

    target = _own_bucket(ctx, s3, "sim2real-xsvc-cfglogs-")
    logged = _own_bucket(ctx, s3, "sim2real-xsvc-cfglogon-")
    unlogged = _own_bucket(ctx, s3, "sim2real-xsvc-cfglogoff-")
    s3.put_bucket_policy(
        Bucket=target,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "logging.s3.amazonaws.com"},
                        "Action": "s3:PutObject",
                        "Resource": f"arn:aws:s3:::{target}/access/*",
                        "Condition": {
                            "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{logged}"},
                            "StringEquals": {"aws:SourceAccount": ctx.account},
                        },
                    }
                ],
            }
        ),
    )
    s3.put_bucket_logging(
        Bucket=logged,
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": target, "TargetPrefix": "access/"}},
    )
    read_back = s3.get_bucket_logging(Bucket=logged).get("LoggingEnabled", {})
    assert read_back.get("TargetBucket") == target, f"bucket logging reads back {read_back!r}"
    assert "LoggingEnabled" not in s3.get_bucket_logging(Bucket=unlogged), "the twin must start unlogged"

    _start_recording_buckets(ctx, cfg, s3, iam)
    # The rule evaluates Config's recorded items, so both buckets are recorded first.
    recorded = _wait_for(
        ctx,
        lambda: _call(lambda: (_recorded(cfg, logged), _recorded(cfg, unlogged), _recorder_state(cfg))),
        lambda r: r[0] and r[1],
        _WAIT_BUDGET_S,
        "Config records both buckets",
        interval_s=2.0,
    )
    assert recorded[0] and recorded[1], recorded
    rule = _managed_rule(ctx, cfg, "S3_BUCKET_LOGGING_ENABLED", "AWS::S3::Bucket")
    _call(lambda: cfg.start_config_rules_evaluation(ConfigRuleNames=[rule]))

    # The verdicts follow Config's recorded items, which arrive asynchronously: poll until both
    # buckets carry the verdict their logging setting calls for.
    verdicts = _wait_for(
        ctx,
        lambda: _call(lambda: (_verdict(cfg, rule, logged), _verdict(cfg, rule, unlogged))),
        lambda v: v == ("COMPLIANT", "NON_COMPLIANT"),
        _WAIT_BUDGET_S,
        f"rule {rule!r} grades the logged bucket COMPLIANT and the unlogged one NON_COMPLIANT",
        interval_s=2.0,
    )
    assert verdicts == ("COMPLIANT", "NON_COMPLIANT"), verdicts

    by_resource = _call(
        lambda: cfg.get_compliance_details_by_resource(ResourceType="AWS::S3::Bucket", ResourceId=unlogged)
    )["EvaluationResults"]
    mine = [
        r["ComplianceType"]
        for r in by_resource
        if r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"] == rule
    ]
    assert mine == ["NON_COMPLIANT"], f"the unlogged bucket's own view of rule {rule!r} is {mine!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
