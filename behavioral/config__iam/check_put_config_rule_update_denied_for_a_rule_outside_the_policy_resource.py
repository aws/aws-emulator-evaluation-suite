"""put-config-rule-update-denied-for-a-rule-outside-the-policy-resource."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-config-rule-update-denied-for-a-rule-outside-the-policy-resource"
GROUP = "authorization"
SERVICES = ["config", "iam"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_KEPT_FIELDS = ("name", "roleARN", "recordingGroup", "recordingMode")
_PUT = "config:PutConfigRule"
_GUARD = 'rule group_named { resourceType == "AWS::Logs::LogGroup" }'


def _refused(fn):
    """(code, message) of the refusal ``fn`` meets; a call that goes through raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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
    """Call ``fn`` again while it raises one of ``codes`` (a new role or grant taking effect)."""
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


def _stopped_recorder(ctx, cfg, iam):
    """A recorder of this check's own, left stopped: Config refuses a rule without one."""
    _make_way(ctx, cfg)
    role_name, role_arn = _role(ctx, iam, "sim2real-xsvc-rec-",
                                {"Service": "config.amazonaws.com"})
    iam.put_role_policy(RoleName=role_name, PolicyName="describe-log-groups",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                            {"Effect": "Allow", "Action": "logs:DescribeLogGroups",
                             "Resource": "*"}]}))
    name = ctx.unique_name("sim2real-xsvc-rec-")
    body = {"name": name, "roleARN": role_arn,
            "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                               "resourceTypes": ["AWS::Logs::LogGroup"]}}
    _patient(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body),
             ("InvalidRoleException",))
    ctx.on_cleanup(_ignore_missing(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException"))


def _guard_rule(name, description):
    return {
        "ConfigRuleName": name,
        "Description": description,
        "Scope": {"ComplianceResourceTypes": ["AWS::Logs::LogGroup"]},
        "Source": {
            "Owner": "CUSTOM_POLICY",
            "SourceDetails": [{"EventSource": "aws.config",
                               "MessageType": "ConfigurationItemChangeNotification"}],
            "CustomPolicyDetails": {"PolicyRuntime": "guard-2.x.x", "PolicyText": _GUARD},
        },
    }


def _new_rule(ctx, cfg, prefix):
    name = ctx.unique_name(prefix)
    cfg.put_config_rule(ConfigRule=_guard_rule(name, "first"), Tags=_LABEL)
    ctx.on_cleanup(lambda n=name: _drop_rule(cfg, n))
    arn = cfg.describe_config_rules(ConfigRuleNames=[name])["ConfigRules"][0]["ConfigRuleArn"]
    assert arn.startswith(f"arn:aws:config:{ctx.region}:{ctx.account}:config-rule/config-rule-"), (
        f"the rule's ARN has an unexpected form: {arn!r}")
    return name, arn


def _description(cfg, name):
    return cfg.describe_config_rules(ConfigRuleNames=[name])["ConfigRules"][0].get("Description")


def _allow_put(iam, role, arns):
    iam.put_role_policy(RoleName=role, PolicyName="update-rules", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _PUT, "Resource": arns}],
    }))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder",
      "resource:account-singleton:config-delivery-channel")
def run(ctx) -> None:
    """PutConfigRule is authorized against the rule's ARN: a caller granted it on one rule updates
    that rule, is refused AccessDeniedException on another, whose Description stays as it was,
    and updates the other too once its ARN joins the policy's Resource.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/security_iam_service-with-iam.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    _stopped_recorder(ctx, cfg, iam)
    mine, mine_arn = _new_rule(ctx, cfg, "sim2real-xsvc-ua-")
    other, other_arn = _new_rule(ctx, cfg, "sim2real-xsvc-ub-")

    editor, editor_arn = _role(ctx, iam, "sim2real-xsvc-ed-",
                               {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    _allow_put(iam, editor, [mine_arn])
    session = ctx.unique_name("ed-")
    granted = _patient(lambda: sts.assume_role(RoleArn=editor_arn, RoleSessionName=session),
                       ("AccessDenied",))
    caller = granted["AssumedRoleUser"]["Arn"]
    assert caller == (f"arn:aws:sts::{ctx.account}:assumed-role/{editor}/{session}"), (
        f"the assumed session's ARN has an unexpected form: {caller!r}")
    keys = granted["Credentials"]
    scoped = ctx.client("config", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    _patient(lambda: scoped.put_config_rule(ConfigRule=_guard_rule(mine, "second")),
             ("AccessDeniedException", "UnrecognizedClientException"))
    seen = _description(cfg, mine)
    assert seen == "second", f"the granted rule's Description is {seen!r}, expected 'second'"

    got = _refused(lambda: scoped.put_config_rule(ConfigRule=_guard_rule(other, "second")))
    want = ("AccessDeniedException",
            f"User: {caller} is not authorized to perform: {_PUT} on resource: {other_arn} "
            f"because no identity-based policy allows the {_PUT} action")
    assert got == want, f"updating a rule outside the Resource gave {got!r}, expected {want!r}"
    kept = _description(cfg, other)
    assert kept == "first", f"the refused rule's Description is {kept!r}, expected 'first'"

    _allow_put(iam, editor, [mine_arn, other_arn])
    _patient(lambda: scoped.put_config_rule(ConfigRule=_guard_rule(other, "second")),
             ("AccessDeniedException",))
    now = _description(cfg, other)
    assert now == "second", f"after the grant the rule's Description is {now!r}, expected 'second'"

    for rule in (mine, other):
        _drop_rule(cfg, rule)
    for rule in (mine, other):
        _await_gone(ctx, cfg, rule)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
