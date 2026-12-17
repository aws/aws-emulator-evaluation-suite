"""resolver-rule-tagged-rule-with-unknown-parameter-name-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-rule-tagged-rule-with-unknown-parameter-name-rejected"
GROUP = "e2e"
SERVICES = ["config", "route53resolver"]

_TYPE = "AWS::Route53Resolver::ResolverRule"
_MANAGED = "ROUTE53_RESOLVER_RESOLVER_RULE_TAGGED"


def _calm(call):
    """call(), backing off a bounded number of times while Config throttles."""
    pause = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _undo(call, *gone_codes):
    """A teardown that runs call() and accepts only the resource's own not-found codes."""

    def run_it():
        try:
            _calm(call)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _refusal(call):
    """(code, message) of the ClientError call() raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _rule_named(cfg, name):
    """The Config rule called name, or None when Config reports no such rule."""
    try:
        return _calm(lambda: cfg.describe_config_rules(ConfigRuleNames=[name]))["ConfigRules"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
            return None
        raise


def _take_over_recording(ctx, cfg):
    """Config allows one customer recorder per Region: note the existing one, remove it before
    creating this check's own, and put it back last."""
    prior = [
        r for r in _calm(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    on = {
        s["name"]
        for s in _calm(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
        if s.get("recording")
    }
    prior_channels = _calm(cfg.describe_delivery_channels)["DeliveryChannels"]

    def restore():
        for rec in prior:
            spec = {k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec}
            _calm(lambda s=spec: cfg.put_configuration_recorder(ConfigurationRecorder=s))
        for chan in prior_channels:
            _calm(lambda c=chan: cfg.put_delivery_channel(DeliveryChannel=c))
        for rec in prior:
            if rec["name"] in on:
                _calm(lambda n=rec["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n))

    ctx.on_cleanup(restore)
    for rec in prior:
        _calm(lambda n=rec["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for chan in prior_channels:
        _calm(lambda n=chan["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for rec in prior:
        _calm(lambda n=rec["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _recorder(ctx, cfg, iam):
    """A stopped recorder for resolver rules, under a role Config may assume."""
    role = ctx.unique_name("sim2real-xsvc-r53rcfg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "config.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "r53r-config"}],
    )["Role"]["Arn"]
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", arn), (
        "CreateRole returned an ARN that is not this account's role of the sent name"
    )

    def drop():
        _undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read"), "NoSuchEntity")()
        _undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["route53resolver:Get*", "route53resolver:List*"], "Resource": "*"}],
    }))
    name = ctx.unique_name("sim2real-xsvc-r53rcfg-rec-")
    spec = {
        "name": name,
        "roleARN": arn,
        "recordingGroup": {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "resourceTypes": [_TYPE],
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
        },
    }
    # IAM reports no moment a new role becomes assumable; Config refuses it until then.
    for attempt in range(10):
        try:
            _calm(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=spec))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 9:
                raise
            time.sleep(3.0 * (attempt + 1))
    ctx.on_cleanup(_undo(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name),
        "NoSuchConfigurationRecorderException",
    ))


def _drop_rule(cfg, name):
    for attempt in range(10):
        try:
            _calm(lambda: cfg.delete_config_rule(ConfigRuleName=name))
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(3.0 * (attempt + 1))


def _put(cfg, name, parameters):
    body = {
        "ConfigRuleName": name,
        "Source": {"Owner": "AWS", "SourceIdentifier": _MANAGED},
        "Scope": {"ComplianceResourceTypes": [_TYPE]},
        "InputParameters": parameters,
    }
    return cfg.put_config_rule(ConfigRule=body, Tags=[{"Key": "sim2real", "Value": "r53r-config"}])


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """ROUTE53_RESOLVER_RESOLVER_RULE_TAGGED takes only its documented requiredKeyTags parameter:
    a misspelt parameter name is refused and no rule is created, while the documented one is kept.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/route53-resolver-resolver-rule-tagged.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    _take_over_recording(ctx, cfg)
    _recorder(ctx, cfg, iam)

    misspelt = json.dumps({"requiredTagKeys": "Owner"})
    refused = ctx.unique_name("sim2real-xsvc-r53r-badparam-")
    ctx.on_cleanup(lambda: _drop_rule(cfg, refused))
    code, message = _refusal(lambda: _calm(lambda: _put(cfg, refused, misspelt)))
    assert code == "InvalidParameterValueException", f"a misspelt parameter name drew {code!r}: {message!r}"
    assert message == f"Unknown parameters provided in the inputParameters: {misspelt}.", (
        f"the refusal message was {message!r}"
    )
    assert _rule_named(cfg, refused) is None, "a refused PutConfigRule still left a rule of that name"

    documented = json.dumps({"requiredKeyTags": "Owner"})
    kept = ctx.unique_name("sim2real-xsvc-r53r-goodparam-")
    _calm(lambda: _put(cfg, kept, documented))
    ctx.on_cleanup(lambda: _drop_rule(cfg, kept))
    stored = _rule_named(cfg, kept)
    assert stored is not None, "the rule with the documented parameter is not listed"
    summary = {
        "source": stored["Source"]["SourceIdentifier"],
        "scope": stored["Scope"].get("ComplianceResourceTypes"),
        "parameters": json.loads(stored["InputParameters"]),
    }
    assert summary == {"source": _MANAGED, "scope": [_TYPE], "parameters": {"requiredKeyTags": "Owner"}}, (
        f"the stored rule reads back as {summary!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
