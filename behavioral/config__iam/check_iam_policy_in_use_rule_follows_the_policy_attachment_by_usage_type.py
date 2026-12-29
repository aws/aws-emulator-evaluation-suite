"""iam-policy-in-use-rule-follows-the-policy-attachment-by-usage-type."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-policy-in-use-rule-follows-the-policy-attachment-by-usage-type"
GROUP = "managed-rule-evaluation"
SERVICES = ["config", "iam"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_KEPT_FIELDS = ("name", "roleARN", "recordingGroup", "recordingMode")


def _ignore_missing(undo, *missing_codes):
    """Run ``undo``; only the resource's own not-found codes count as already done."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return go


def _patient(fn, codes, tries=8):
    """Call ``fn`` again while it raises one of ``codes`` (a new IAM role reaching Config)."""
    pause = 1.0
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _make_way(ctx, cfg):
    """Config keeps one customer recorder and one delivery channel per Region: lift any present
    pair out before this check's own, and put it back as it was once the check's pair is gone."""
    found = [r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
             if not r.get("servicePrincipal")]
    live = {s["name"] for s in cfg.describe_configuration_recorder_status()[
        "ConfigurationRecordersStatus"] if s.get("recording")}
    channels = cfg.describe_delivery_channels()["DeliveryChannels"]

    def restore():
        for rec in found:
            cfg.put_configuration_recorder(
                ConfigurationRecorder={k: rec[k] for k in _KEPT_FIELDS if k in rec})
        for ch in channels:
            cfg.put_delivery_channel(DeliveryChannel=ch)
        for rec in found:
            if rec["name"] in live:
                cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"])

    ctx.on_cleanup(restore)
    for rec in found:
        if rec["name"] in live:
            cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"])
    for ch in channels:
        cfg.delete_delivery_channel(DeliveryChannelName=ch["name"])
    for rec in found:
        cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"])


def _remove_role(iam, name):
    for arn in [p["PolicyArn"] for p in
                iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]]:
        iam.detach_role_policy(RoleName=name, PolicyArn=arn)
    for inline in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=inline)
    iam.delete_role(RoleName=name)


def _role(ctx, iam, prefix, principal):
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda n=name: _remove_role(iam, n), "NoSuchEntity"))
    return name, arn


def _empty_and_delete(s3, bucket):
    for n in range(6):
        listed = s3.list_objects_v2(Bucket=bucket)
        keys = [{"Key": o["Key"]} for o in listed.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
            continue
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or n == 5:
                raise
        time.sleep(2.0)
    raise AssertionError(f"bucket {bucket!r} still held objects after six passes")


def _delivery_bucket(ctx, s3):
    """A bucket of this check's own that Config may deliver into for this account."""
    bucket = ctx.unique_name("sim2real-xsvc-cfgd-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_ignore_missing(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    same_account = {"StringEquals": {"AWS:SourceAccount": ctx.account}}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{bucket}", "Condition": same_account},
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/Config/*",
             "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    }))
    return bucket


def _record_iam(ctx, cfg, iam, s3):
    """Record IAM policies and roles with a recorder, channel and bucket of this check's own."""
    _make_way(ctx, cfg)
    bucket = _delivery_bucket(ctx, s3)
    role_name, role_arn = _role(ctx, iam, "sim2real-xsvc-rec-",
                                {"Service": "config.amazonaws.com"})
    # Recording reads IAM; the managed rule reads the recorded items and reports through the role.
    iam.put_role_policy(RoleName=role_name, PolicyName="record-and-deliver", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:Get*", "iam:List*"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["config:SelectResourceConfig",
                                           "config:BatchGetResourceConfig",
                                           "config:GetResourceConfigHistory",
                                           "config:PutEvaluations"], "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*"},
        ],
    }))
    name = ctx.unique_name("sim2real-xsvc-rec-")
    body = {"name": name, "roleARN": role_arn,
            "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                               "resourceTypes": ["AWS::IAM::Policy", "AWS::IAM::Role"]}}
    _patient(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body),
             ("InvalidRoleException",))
    ctx.on_cleanup(_ignore_missing(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException"))
    channel = ctx.unique_name("sim2real-xsvc-ch-")
    _patient(lambda: cfg.put_delivery_channel(DeliveryChannel={"name": channel, "s3BucketName": bucket}),
             ("InsufficientDeliveryPolicyException",))
    ctx.on_cleanup(_ignore_missing(
        lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
        "NoSuchDeliveryChannelException"))
    cfg.start_configuration_recorder(ConfigurationRecorderName=name)
    ctx.on_cleanup(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=name))


def _attachments(ctx, cfg, policy_id, want):
    """Poll the policy's latest configuration item until it records ``want`` attachments."""
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 60.0))
    seen = None
    while time.monotonic() < deadline:
        try:
            items = cfg.get_resource_config_history(
                resourceType="AWS::IAM::Policy", resourceId=policy_id, limit=1)["configurationItems"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotDiscoveredException":
                raise
            items = []
        if items and items[0].get("configuration"):
            seen = json.loads(items[0]["configuration"]).get("attachmentCount")
            if seen == want:
                return
        time.sleep(2.0)
    raise AssertionError(f"the policy's configuration item records attachmentCount {seen!r}, "
                         f"expected {want!r}")


def _drop_rule(cfg, name):
    """Start the rule's deletion, waiting out an evaluation in progress."""
    pause = 2.0
    for n in range(8):
        try:
            cfg.delete_config_rule(ConfigRuleName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or n == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _await_gone(ctx, cfg, name):
    """Poll until Config no longer describes the deleted rule."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(300.0, left - 30.0))
    state = None
    while time.monotonic() < deadline:
        try:
            state = cfg.describe_config_rules(ConfigRuleNames=[name])["ConfigRules"][0][
                "ConfigRuleState"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"rule {name!r} is still described as {state!r} after its delete")


def _usage_rule(ctx, cfg, policy_arn, usage):
    name = ctx.unique_name(f"sim2real-xsvc-{usage.lower().replace('_', '')}-")
    cfg.put_config_rule(
        ConfigRule={
            "ConfigRuleName": name,
            "Source": {"Owner": "AWS", "SourceIdentifier": "IAM_POLICY_IN_USE"},
            "InputParameters": json.dumps({"policyARN": policy_arn, "policyUsageType": usage}),
            "MaximumExecutionFrequency": "One_Hour",
        },
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda n=name: _drop_rule(cfg, n))
    return name


def _verdict(cfg, rule):
    """The rule's (ComplianceType, ResourceType, ResourceId) rows, all compliance types included."""
    rows = []
    token = None
    while True:
        kw = {"ConfigRuleName": rule,
              "ComplianceTypes": ["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE"]}
        if token:
            kw["NextToken"] = token
        page = cfg.get_compliance_details_by_config_rule(**kw)
        for r in page["EvaluationResults"]:
            q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            rows.append((r["ComplianceType"], q["ResourceType"], q["ResourceId"]))
        token = page.get("NextToken")
        if not token:
            return rows


def _await_verdict(ctx, cfg, rule, want, nudge=None):
    """Poll the rule's results until they are exactly ``want``; raise with the last rows seen.

    ``nudge`` re-runs the evaluation every 90 s while the answer has not moved, up to 4 times.
    """
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 60.0))
    rows = []
    nudged, last_nudge = 0, time.monotonic()
    while time.monotonic() < deadline:
        rows = _verdict(cfg, rule)
        if rows == want:
            return
        if nudge and nudged < 4 and time.monotonic() - last_nudge > 90.0:
            nudge()
            nudged, last_nudge = nudged + 1, time.monotonic()
        time.sleep(2.0)
    raise AssertionError(f"rule results for {rule!r} were {rows!r}, expected {want!r}")


def _role_item_policies(ctx, cfg, role_id, want):
    """Poll the role's latest configuration item until its attached policy ARNs are ``want``."""
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 60.0))
    seen = None
    while time.monotonic() < deadline:
        try:
            items = cfg.get_resource_config_history(
                resourceType="AWS::IAM::Role", resourceId=role_id, limit=1)["configurationItems"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotDiscoveredException":
                raise
            items = []
        if items and items[0].get("configuration"):
            conf = json.loads(items[0]["configuration"])
            seen = sorted(p["policyArn"] for p in conf.get("attachedManagedPolicies", []))
            if seen == want:
                return
        time.sleep(2.0)
    raise AssertionError(f"the role's configuration item lists {seen!r}, expected {want!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api",
      "resource:account-singleton:config-recorder",
      "resource:account-singleton:config-delivery-channel")
def run(ctx) -> None:
    """IAM_POLICY_IN_USE judges the account by where IAM has the policyARN attached: a policy on a
    role is COMPLIANT under policyUsageType IAM_ROLE and NON_COMPLIANT under IAM_USER, and
    detaching it from the role turns the IAM_ROLE rule NON_COMPLIANT on re-evaluation.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/iam-policy-in-use.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    _record_iam(ctx, cfg, iam, s3)

    policy_name = ctx.unique_name("sim2real-xsvc-pol-")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:GetQueueUrl",
         "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{policy_name}"}]}
    policy = iam.create_policy(PolicyName=policy_name, PolicyDocument=json.dumps(doc),
                               Tags=_LABEL)["Policy"]
    policy_arn = policy["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_policy(PolicyArn=policy_arn),
                                   "NoSuchEntity"))
    assert policy_arn.endswith(f":{ctx.account}:policy/{policy_name}"), (
        f"the new policy's ARN has an unexpected form: {policy_arn!r}")
    assert re.fullmatch(r"ANPA[A-Z0-9]{16,}", policy["PolicyId"]), (
        f"the new policy's PolicyId is not ANPA plus 16+ upper-case alphanumerics "
        f"(prefix {policy['PolicyId'][:4]!r}, length {len(policy['PolicyId'])})")

    holder, _ = _role(ctx, iam, "sim2real-xsvc-hold-", {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    holder_id = iam.get_role(RoleName=holder)["Role"]["RoleId"]
    assert re.fullmatch(r"AROA[A-Z0-9]{16,}", holder_id), (
        f"the role's RoleId is not AROA plus 16+ upper-case alphanumerics "
        f"(prefix {holder_id[:4]!r}, length {len(holder_id)})")
    iam.attach_role_policy(RoleName=holder, PolicyArn=policy_arn)
    _attachments(ctx, cfg, policy["PolicyId"], 1)
    _role_item_policies(ctx, cfg, holder_id, [policy_arn])

    on_role = _usage_rule(ctx, cfg, policy_arn, "IAM_ROLE")
    on_user = _usage_rule(ctx, cfg, policy_arn, "IAM_USER")
    account = [("AWS::::Account", ctx.account)]

    _await_verdict(ctx, cfg, on_role, [("COMPLIANT", *account[0])])
    _await_verdict(ctx, cfg, on_user, [("NON_COMPLIANT", *account[0])])

    iam.detach_role_policy(RoleName=holder, PolicyArn=policy_arn)
    attached = iam.list_attached_role_policies(RoleName=holder)["AttachedPolicies"]
    assert attached == [], f"the role still lists attached policies after detach: {attached!r}"
    _attachments(ctx, cfg, policy["PolicyId"], 0)
    _role_item_policies(ctx, cfg, holder_id, [])

    def evaluate():
        # One evaluation per rule at a time and one start per minute: wait out a running one.
        _patient(lambda: cfg.start_config_rules_evaluation(ConfigRuleNames=[on_role]),
                 ("LimitExceededException",))

    evaluate()
    _await_verdict(ctx, cfg, on_role, [("NON_COMPLIANT", *account[0])], nudge=evaluate)

    for rule in (on_role, on_user):
        _drop_rule(cfg, rule)
    for rule in (on_role, on_user):
        _await_gone(ctx, cfg, rule)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
