"""eip-attached-rule-proactive-mode-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eip-attached-rule-proactive-mode-rejected"
GROUP = "proactive-evaluation"
SERVICES = ["config"]

_EIP_TYPE = "AWS::EC2::EIP"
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
_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_MODES_MESSAGE = (
    "The AWS Config rule you are enabling does not support the specified evaluation modes. "
    "Confirm the evaluation modes for the rule are valid and try again."
)


def _throttle_safe(fn):
    """Run fn, backing off on Config's control-plane throttling; at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success raises, naming what came back."""
    try:
        result = _throttle_safe(fn)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _gone_ok(fn, *codes):
    """A teardown step that tolerates only the resource's own not-found codes."""

    def step():
        try:
            _throttle_safe(fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return step


def _wait_for(read, done, *, ctx, cap_s, what):
    """Poll read() until done(value); bounded by cap_s and the runner's remaining time."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 5.0))
    end = time.monotonic() + limit
    value = None
    while time.monotonic() < end:
        value = read()
        if done(value):
            return value
        time.sleep(2.0)
    raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {value!r}")


def _keep_prior_recorders(ctx, cfg):
    """Config allows one customer-managed recorder per Region: note what exists, remove it before
    this check creates its own, and put the same recorders back in the last teardown."""
    prior = [
        r
        for r in _throttle_safe(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    running = {
        s["name"]
        for s in _throttle_safe(cfg.describe_configuration_recorder_status)[
            "ConfigurationRecordersStatus"
        ]
        if s.get("recording")
    }
    channels = _throttle_safe(cfg.describe_delivery_channels)["DeliveryChannels"]

    def put_back():
        for rec in prior:
            body = {k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec}
            _throttle_safe(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))
        for ch in channels:
            _throttle_safe(lambda c=ch: cfg.put_delivery_channel(DeliveryChannel=c))
        for rec in prior:
            if rec["name"] in running:
                _throttle_safe(
                    lambda n=rec["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n)
                )

    ctx.on_cleanup(put_back)
    for rec in prior:
        _throttle_safe(lambda n=rec["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for ch in channels:
        _throttle_safe(lambda n=ch["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for rec in prior:
        _throttle_safe(lambda n=rec["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _rule(name, modes):
    """An EIP_ATTACHED managed rule body evaluated in the given modes."""
    return {
        "ConfigRuleName": name,
        "Scope": {"ComplianceResourceTypes": [_EIP_TYPE]},
        "Source": {"Owner": "AWS", "SourceIdentifier": "EIP_ATTACHED"},
        "EvaluationModes": [{"Mode": m} for m in modes],
    }


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:config-recorder",
    "resource:account-singleton:config-delivery-channel",
)
def run(ctx) -> None:
    """PutConfigRule refuses the EIP_ATTACHED managed rule in PROACTIVE mode, alone or with
    DETECTIVE, and creates no rule; the same rule in DETECTIVE mode alone is accepted and ACTIVE.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/eip-attached.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cfg-eip-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    _keep_prior_recorders(ctx, cfg)

    recorder = ctx.unique_name("sim2real-cfg-eip-rec-")
    body = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": [_EIP_TYPE]},
    }
    # A just-created role is refused with InvalidRoleException until IAM has propagated it.
    for attempt in range(10):
        try:
            _throttle_safe(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 1.5**attempt, 15.0))
    ctx.on_cleanup(
        _gone_ok(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )

    rule = ctx.unique_name("sim2real-cfg-eip-rule-")
    # Registered before the refused puts: a target that wrongly accepts one leaves a rule behind.
    ctx.on_cleanup(
        _gone_ok(lambda: cfg.delete_config_rule(ConfigRuleName=rule), "NoSuchConfigRuleException")
    )
    for modes in (["PROACTIVE"], ["DETECTIVE", "PROACTIVE"]):
        got = _refusal(lambda m=modes: cfg.put_config_rule(ConfigRule=_rule(rule, m), Tags=_TAGS))
        assert got == ("InvalidParameterValueException", _MODES_MESSAGE), (
            f"modes {modes}: expected the evaluation-mode refusal, got {got!r}"
        )

    missing = (
        "NoSuchConfigRuleException",
        "One or more ConfigRules provided in the request are invalid. Please check the configRule names.",
    )
    got = _refusal(lambda: cfg.describe_config_rules(ConfigRuleNames=[rule]))
    assert got == missing, f"after the refusals the rule should not exist; DescribeConfigRules gave {got!r}"

    _throttle_safe(lambda: cfg.put_config_rule(ConfigRule=_rule(rule, ["DETECTIVE"]), Tags=_TAGS))
    active = _wait_for(
        lambda: _throttle_safe(lambda: cfg.describe_config_rules(ConfigRuleNames=[rule]))["ConfigRules"][0],
        lambda r: r["ConfigRuleState"] == "ACTIVE",
        ctx=ctx,
        cap_s=180,
        what=f"rule {rule} reaching ACTIVE",
    )
    assert active["EvaluationModes"] == [{"Mode": "DETECTIVE"}], (
        f"the accepted rule reports modes {active['EvaluationModes']!r}, expected DETECTIVE only"
    )
    assert active["Source"] == {"Owner": "AWS", "SourceIdentifier": "EIP_ATTACHED"}, active["Source"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
