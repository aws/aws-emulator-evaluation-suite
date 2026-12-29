"""iam-policy-in-use-rule-without-policy-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-policy-in-use-rule-without-policy-arn-rejected"
GROUP = "managed-rule-parameters"
SERVICES = ["config", "iam"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_KEPT_FIELDS = ("name", "roleARN", "recordingGroup", "recordingMode")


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
    # A managed rule reads recorded items and reports its verdict through this role.
    iam.put_role_policy(RoleName=role_name, PolicyName="evaluate", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": [
            "config:SelectResourceConfig", "config:BatchGetResourceConfig",
            "config:GetResourceConfigHistory", "config:PutEvaluations"], "Resource": "*"}],
    }))
    name = ctx.unique_name("sim2real-xsvc-rec-")
    body = {"name": name, "roleARN": role_arn,
            "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                               "resourceTypes": ["AWS::IAM::Policy"]}}
    _patient(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body),
             ("InvalidRoleException",))
    ctx.on_cleanup(_ignore_missing(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException"))


def _rule_body(name, params):
    return {"ConfigRuleName": name,
            "Source": {"Owner": "AWS", "SourceIdentifier": "IAM_POLICY_IN_USE"},
            "InputParameters": json.dumps(params),
            "MaximumExecutionFrequency": "TwentyFour_Hours"}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder",
      "resource:account-singleton:config-delivery-channel")
def run(ctx) -> None:
    """IAM_POLICY_IN_USE requires its policyARN parameter: a rule given only policyUsageType is
    refused and never created, while the same rule naming an IAM policy's ARN is accepted as sent.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/iam-policy-in-use.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")

    _stopped_recorder(ctx, cfg, iam)
    policy_name = ctx.unique_name("sim2real-xsvc-pol-")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sqs:GetQueueUrl",
         "Resource": f"arn:aws:sqs:{ctx.region}:{ctx.account}:{policy_name}"}]}
    policy_arn = iam.create_policy(PolicyName=policy_name, PolicyDocument=json.dumps(doc),
                                   Tags=_LABEL)["Policy"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_policy(PolicyArn=policy_arn),
                                   "NoSuchEntity"))
    assert policy_arn.endswith(f":{ctx.account}:policy/{policy_name}"), (
        f"the new policy's ARN has an unexpected form: {policy_arn!r}")

    bare = ctx.unique_name("sim2real-xsvc-nop-")
    ctx.on_cleanup(lambda: _drop_rule(cfg, bare))
    got = _refused(lambda: cfg.put_config_rule(
        ConfigRule=_rule_body(bare, {"policyUsageType": "IAM_ROLE"}), Tags=_LABEL))
    want = ("InvalidParameterValueException", "The required parameter [policyARN] is not present in the inputParameters")
    assert got == want, f"a rule without policyARN gave {got!r}, expected {want!r}"
    absent = _refused(lambda: cfg.describe_config_rules(ConfigRuleNames=[bare]))
    gone = ("NoSuchConfigRuleException", "One or more ConfigRules provided in the request are "
            "invalid. Please check the configRule names.")
    assert absent == gone, f"reading the refused rule gave {absent!r}, expected {gone!r}"

    named = ctx.unique_name("sim2real-xsvc-arn-")
    params = {"policyARN": policy_arn, "policyUsageType": "IAM_ROLE"}
    cfg.put_config_rule(ConfigRule=_rule_body(named, params), Tags=_LABEL)
    ctx.on_cleanup(lambda: _drop_rule(cfg, named))
    rules = cfg.describe_config_rules(ConfigRuleNames=[named])["ConfigRules"]
    assert len(rules) == 1, f"describe returned {len(rules)} rules for one name: {rules!r}"
    stored = json.loads(rules[0]["InputParameters"])
    assert stored == params, f"the accepted rule stores {stored!r}, expected {params!r}"
    source = rules[0]["Source"]
    assert source == {"Owner": "AWS", "SourceIdentifier": "IAM_POLICY_IN_USE"}, (
        f"the accepted rule's Source is {source!r}")

    _drop_rule(cfg, named)
    _await_gone(ctx, cfg, named)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
