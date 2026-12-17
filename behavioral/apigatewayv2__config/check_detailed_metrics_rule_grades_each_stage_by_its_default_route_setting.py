"""detailed-metrics-rule-grades-each-stage-by-its-default-route-setting."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "detailed-metrics-rule-grades-each-stage-by-its-default-route-setting"
GROUP = "compliance"
SERVICES = ["apigatewayv2", "config"]

STAGE_TYPE = "AWS::ApiGatewayV2::Stage"
RULE_ID = "API_GWV2_STAGE_DEFAULT_ROUTE_DETAILED_METRICS_ENABLED"
LABEL = "apigwv2-detailed-metrics-rule"


def _paced(op, tries=8):
    """Run ``op``, waiting out Config's control-plane throttling with exponential backoff."""
    for attempt in range(tries):
        try:
            return op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == tries - 1:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    raise AssertionError("unreachable")


def _gone(op, *codes):
    """A teardown running ``op`` that returns only when AWS says the target is already gone."""

    def undo():
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _window(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _wait_for(read, ok, cap_s, what, ctx):
    deadline = time.monotonic() + _window(ctx, cap_s)
    seen = None
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached; last read {seen!r}; recorder status "
                                 f"{_recorder_state(ctx.client('config'))!r}")
        time.sleep(2.0)


def _recorder_state(cfg):
    return [
        {k: s.get(k) for k in ("recording", "lastStatus", "lastErrorCode", "lastErrorMessage")}
        for s in cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    ]


def _keep_config_singletons(ctx, cfg):
    """One recorder and one delivery channel exist per Region: note what is there, restore it
    after the check, and clear it now so this check's own pair can be created."""
    recorders = [
        r for r in _paced(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    statuses = _paced(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
    running = {s["name"] for s in statuses if s.get("recording")}
    channels = _paced(cfg.describe_delivery_channels)["DeliveryChannels"]

    def restore():
        for r in recorders:
            body = {k: r[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in r}
            _paced(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))
        for c in channels:
            _paced(lambda c=c: cfg.put_delivery_channel(DeliveryChannel=c))
        for name in running:
            _paced(lambda n=name: cfg.start_configuration_recorder(ConfigurationRecorderName=n))

    ctx.on_cleanup(restore)
    for r in recorders:
        _paced(lambda n=r["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for c in channels:
        _paced(lambda n=c["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for r in recorders:
        _paced(lambda n=r["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _empty_bucket_then_delete(s3, bucket):
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delivery_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-xsvc-cfgdl-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_bucket_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": LABEL}]})
    principal = {"Service": "config.amazonaws.com"}
    own = {"StringEquals": {"AWS:SourceAccount": ctx.account}}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": principal, "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{bucket}", "Condition": own},
            {"Effect": "Allow", "Principal": principal, "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/Config/*",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    return bucket


def _recorder_role(ctx, iam, bucket):
    """A role Config assumes to read API Gateway stages and write to the delivery bucket."""
    name = ctx.unique_name("sim2real-xsvc-cfgrec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "apigateway:GET",
         "Resource": f"arn:aws:apigateway:{ctx.region}::/*"},
        {"Effect": "Allow", "Action": ["config:Put*", "tag:GetResources"], "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="config-recording", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="config-recording"), "NoSuchEntity"))
    return arn


def _record_stages(ctx, cfg, role_arn, bucket):
    """A recorder limited to API Gateway V2 stages, its delivery channel, and recording started."""
    recorder = ctx.unique_name("sim2real-xsvc-rec-")
    body = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {
            "allSupported": False, "includeGlobalResourceTypes": False,
            "resourceTypes": [STAGE_TYPE],
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
        },
    }
    # A new role is not assumable by Config at once; the put is refused until it propagates.
    for attempt in range(10):
        try:
            _paced(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(_gone(
        lambda: _paced(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder)),
        "NoSuchConfigurationRecorderException"))
    channel = ctx.unique_name("sim2real-xsvc-chan-")
    for attempt in range(10):
        try:
            _paced(lambda: cfg.put_delivery_channel(
                DeliveryChannel={"name": channel, "s3BucketName": bucket}))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientDeliveryPolicyException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(_gone(
        lambda: _paced(lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel)),
        "NoSuchDeliveryChannelException"))
    _paced(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=recorder))
    ctx.on_cleanup(_gone(
        lambda: _paced(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder)),
        "NoSuchConfigurationRecorderException"))


def _stage_resources(cfg):
    """Every discovered API Gateway V2 stage, as Config lists it."""
    found = []
    for page in cfg.get_paginator("list_discovered_resources").paginate(resourceType=STAGE_TYPE):
        found.extend(page.get("resourceIdentifiers", []))
    return found


def _own_stage(resources, api_id, stage):
    """The listed resources naming this API's stage by id or by name."""
    return [
        r for r in resources
        if api_id in r.get("resourceId", "")
        and (stage in r["resourceId"].split("/") or r.get("resourceName") == stage)
    ]


def _latest_item(cfg, resource_id):
    try:
        items = cfg.get_resource_config_history(
            resourceType=STAGE_TYPE, resourceId=resource_id, limit=1)["configurationItems"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotDiscoveredException":
            return None
        raise
    return items[0] if items else None


def _verdicts(cfg, rule):
    out = {}
    for page in cfg.get_paginator("get_compliance_details_by_config_rule").paginate(ConfigRuleName=rule):
        for r in page.get("EvaluationResults", []):
            q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            out[q["ResourceId"]] = r["ComplianceType"]
    return out


def _delete_rule(cfg, rule):
    try:
        _paced(lambda: cfg.delete_config_rule(ConfigRuleName=rule))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchConfigRuleException":
            raise


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:config-delivery-channel",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """API_GWV2_STAGE_DEFAULT_ROUTE_DETAILED_METRICS_ENABLED grades two stages of one HTTP API by
    the detailedMetricsEnabled value Config recorded for each: false is NON_COMPLIANT, true is
    COMPLIANT.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/api-gwv2-stage-default-route-detailed-metrics-enabled.html
    """
    cfg = ctx.client("config")
    gw = ctx.client("apigatewayv2")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    _keep_config_singletons(ctx, cfg)
    bucket = _delivery_bucket(ctx, s3)
    role_arn = _recorder_role(ctx, iam, bucket)

    api_id = gw.create_api(
        Name=ctx.unique_name("sim2real-xsvc-metrics-api-"), ProtocolType="HTTP",
        Tags={"sim2real": LABEL},
    )["ApiId"]
    ctx.on_cleanup(_gone(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))

    _record_stages(ctx, cfg, role_arn, bucket)

    wanted = {"metered": True, "unmetered": False}
    for stage, enabled in wanted.items():
        gw.create_stage(ApiId=api_id, StageName=stage, Tags={"sim2real": LABEL},
                        DefaultRouteSettings={"DetailedMetricsEnabled": enabled})
        stored = gw.get_stage(ApiId=api_id, StageName=stage)["DefaultRouteSettings"]
        assert stored.get("DetailedMetricsEnabled") is enabled, (
            f"stage {stage!r} stored default route settings {stored!r}")

    ids = {}
    for stage, enabled in wanted.items():
        listed = _wait_for(lambda: _stage_resources(cfg),
                           lambda rs, s=stage: bool(_own_stage(rs, api_id, s)), 420,
                           f"Config discovers stage {stage!r}", ctx)
        found = _own_stage(listed, api_id, stage)
        assert len(found) == 1, f"expected one discovered resource for stage {stage!r}, got {found!r}"
        ids[stage] = found[0]["resourceId"]
        item = _wait_for(lambda s=stage: _latest_item(cfg, ids[s]), lambda i: i is not None, 300,
                         f"a configuration item for stage {stage!r}", ctx)
        conf = json.loads(item["configuration"])
        recorded = (conf.get("defaultRouteSettings") or {}).get("detailedMetricsEnabled")
        assert recorded is enabled, (
            f"Config recorded detailedMetricsEnabled={recorded!r} for stage {stage!r}, "
            f"expected {enabled!r}")

    rule = ctx.unique_name("sim2real-xsvc-metrics-rule-")
    _paced(lambda: cfg.put_config_rule(
        ConfigRule={"ConfigRuleName": rule,
                    "Source": {"Owner": "AWS", "SourceIdentifier": RULE_ID},
                    "Scope": {"ComplianceResourceTypes": [STAGE_TYPE]}},
        Tags=[{"Key": "sim2real", "Value": LABEL}]))
    ctx.on_cleanup(lambda: _delete_rule(cfg, rule))

    verdicts = _wait_for(lambda: _verdicts(cfg, rule), lambda v: all(i in v for i in ids.values()),
                         600, f"rule {rule!r} evaluates both stages", ctx)
    assert verdicts[ids["metered"]] == "COMPLIANT", (
        f"a stage with detailed metrics on must be COMPLIANT, got {verdicts[ids['metered']]!r}")
    assert verdicts[ids["unmetered"]] == "NON_COMPLIANT", (
        f"a stage with detailed metrics off must be NON_COMPLIANT, got "
        f"{verdicts[ids['unmetered']]!r}")
    def per_resource():
        results = _paced(lambda: cfg.get_compliance_details_by_resource(
            ResourceType=STAGE_TYPE, ResourceId=ids["unmetered"]))["EvaluationResults"]
        return [r for r in results
                if r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"]
                == rule]

    mine = _wait_for(per_resource, bool, 300,
                     f"the per-resource view of stage 'unmetered' lists rule {rule!r}", ctx)
    assert [r["ComplianceType"] for r in mine] == ["NON_COMPLIANT"], (
        f"the per-resource view of stage 'unmetered' under the rule reads {mine!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
