"""put-config-rule-proactive-mode-on-detective-only-managed-rule-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-config-rule-proactive-mode-on-detective-only-managed-rule-rejected"
GROUP = "proactive-evaluation"
SERVICES = ["config"]

_TAGS = [{"Key": "sim2real", "Value": "proactive-mode-refusal"}]
_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "config.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)
_DESCRIBE_SUBNETS = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "ec2:DescribeSubnets", "Resource": "*"}],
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


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _modes(cfg, rule):
    """The EvaluationModes DescribeConfigRules reports for ``rule``."""
    return cfg.describe_config_rules(ConfigRuleNames=[rule])["ConfigRules"][0].get("EvaluationModes")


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


def _idle_recorder(ctx, cfg, iam):
    """A recorder of the check's own, never started: PutConfigRule is refused without one."""
    role = ctx.unique_name("sim2real-cfg-modes-")[:64]
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="describe", PolicyDocument=_DESCRIBE_SUBNETS)
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe"), "NoSuchEntity")
    )
    name = ctx.unique_name("sim2real-cfg-modes-rec-")
    body = {
        "name": name,
        "roleARN": arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::EC2::Subnet"]},
    }
    for attempt in range(10):
        try:
            cfg.put_configuration_recorder(ConfigurationRecorder=body)
            break
        except ClientError as exc:
            # Config refuses a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
            "NoSuchConfigurationRecorderException",
        )
    )


def _rule(name, identifier, resource_type, modes):
    return {
        "ConfigRuleName": name,
        "Scope": {"ComplianceResourceTypes": [resource_type]},
        "Source": {"Owner": "AWS", "SourceIdentifier": identifier},
        "EvaluationModes": [{"Mode": m} for m in modes],
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """PutConfigRule turns on PROACTIVE only for a managed rule that supports it: a detective-only rule
    asking for PROACTIVE is refused (InvalidParameterValueException) and not created or changed.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_turn-on-proactive-rules.html
    Reference: https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-evaluation-mode.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    _set_aside_existing_recorder(ctx, cfg)
    _idle_recorder(ctx, cfg, iam)

    proactive = ctx.unique_name("sim2real-cfg-subnet-proactive-")
    cfg.put_config_rule(
        ConfigRule=_rule(
            proactive, "SUBNET_AUTO_ASSIGN_PUBLIC_IP_DISABLED", "AWS::EC2::Subnet", ["PROACTIVE"]
        ),
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        _teardown(lambda: cfg.delete_config_rule(ConfigRuleName=proactive), "NoSuchConfigRuleException")
    )
    got = _modes(cfg, proactive)
    assert got == [{"Mode": "PROACTIVE"}], (
        f"a rule that supports proactive evaluation was put with PROACTIVE, it reads back {got!r}"
    )

    versioning = ctx.unique_name("sim2real-cfg-versioning-")
    expected = (
        "InvalidParameterValueException",
        "The AWS Config rule you are enabling does not support the specified evaluation modes. "
        "Confirm the evaluation modes for the rule are valid and try again.",
    )
    # Registered before the attempt: a target that wrongly accepts the rule still has it deleted.
    ctx.on_cleanup(
        _teardown(lambda: cfg.delete_config_rule(ConfigRuleName=versioning), "NoSuchConfigRuleException")
    )
    refused = _refusal(
        lambda: cfg.put_config_rule(
            ConfigRule=_rule(versioning, "S3_BUCKET_VERSIONING_ENABLED", "AWS::S3::Bucket", ["PROACTIVE"]),
            Tags=_TAGS,
        )
    )
    assert refused == expected, f"PROACTIVE on a detective-only rule answered {refused!r}, expected {expected!r}"
    absent = _refusal(lambda: cfg.describe_config_rules(ConfigRuleNames=[versioning]))
    assert absent[0] == "NoSuchConfigRuleException", (
        f"the refused rule must not exist; DescribeConfigRules answered {absent!r}"
    )

    cfg.put_config_rule(
        ConfigRule=_rule(versioning, "S3_BUCKET_VERSIONING_ENABLED", "AWS::S3::Bucket", ["DETECTIVE"]),
        Tags=_TAGS,
    )
    got = _modes(cfg, versioning)
    assert got == [{"Mode": "DETECTIVE"}], f"the same rule put with DETECTIVE reads back {got!r}"

    widened = _refusal(
        lambda: cfg.put_config_rule(
            ConfigRule=_rule(
                versioning, "S3_BUCKET_VERSIONING_ENABLED", "AWS::S3::Bucket", ["DETECTIVE", "PROACTIVE"]
            )
        )
    )
    assert widened == expected, (
        f"adding PROACTIVE to the existing detective-only rule answered {widened!r}, expected {expected!r}"
    )
    got = _modes(cfg, versioning)
    assert got == [{"Mode": "DETECTIVE"}], f"the refused update changed the rule's modes to {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
