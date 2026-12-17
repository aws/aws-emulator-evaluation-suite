"""proactive-mode-on-multiple-eni-check-rule-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "proactive-mode-on-multiple-eni-check-rule-rejected"
GROUP = "compliance"
SERVICES = ["config"]

def _call(fn, **kwargs):
    """One Config request, backing off a bounded number of times when the caller is throttled."""
    for attempt in range(6):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 5:
                raise
            time.sleep(1.5 * 2**attempt)
    raise AssertionError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup that runs undo() and raises on anything but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s=150.0):
    """Re-read until done(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _hold_recorder(ctx, cfg, iam):
    """Give the Region's one customer-managed recorder to this check (never started).

    A recorder already there is set aside first and put back, recording as before, at the end.
    """
    prior = [
        r
        for r in _call(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    statuses = _call(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
    was_recording = {s["name"] for s in statuses if s.get("recording")}

    def _put_back():
        for rec in prior:
            body = {k: rec[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in rec}
            _call(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            if rec["name"] in was_recording:
                _call(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=rec["name"]))

    ctx.on_cleanup(_put_back)
    for rec in prior:
        if rec["name"] in was_recording:
            _call(lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=rec["name"]))
        _call(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=rec["name"]))

    role = ctx.unique_name("sim2real-cfgrec-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole must return the ARN of the role it created in this account; got one of length {len(role_arn)}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "config:Describe*", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="describe", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="describe"), "NoSuchEntity")
    )

    name = ctx.unique_name("sim2real-cfgrec-")
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::S3::Bucket"]},
    }
    for attempt in range(10):
        try:
            _call(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            # A role IAM has only just created is refused until it propagates.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    ctx.on_cleanup(
        _teardown(
            lambda: _call(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name)),
            "NoSuchConfigurationRecorderException",
        )
    )
    return name


def _drop_rule(cfg, name):
    """Delete a rule and wait until Config no longer knows it."""
    for attempt in range(8):
        try:
            _call(cfg.delete_config_rule, ConfigRuleName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(min(2.0 * 2**attempt, 20.0))
    deadline = time.monotonic() + 180.0
    while True:
        try:
            _call(cfg.describe_config_rules, ConfigRuleNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"rule {name!r} still listed 180s after its delete")
        time.sleep(2.0)


def _refusal(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _eni_rule(name, modes):
    return {
        "ConfigRuleName": name,
        "Source": {"Owner": "AWS", "SourceIdentifier": "EC2_INSTANCE_MULTIPLE_ENI_CHECK"},
        "Scope": {"ComplianceResourceTypes": ["AWS::EC2::Instance"]},
        "EvaluationModes": [{"Mode": m} for m in modes],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """PutConfigRule refuses EC2_INSTANCE_MULTIPLE_ENI_CHECK in PROACTIVE mode and creates no rule,
    while the same rule in DETECTIVE mode is accepted.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-evaluation-mode.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    _hold_recorder(ctx, cfg, iam)
    rule = ctx.unique_name("sim2real-eni-")
    ctx.on_cleanup(lambda n=rule: _drop_rule(cfg, n))

    code, message = _refusal(
        lambda: cfg.put_config_rule(ConfigRule=_eni_rule(rule, ["PROACTIVE"]), Tags=[{"Key": "sim2real", "Value": CHECK}])
    )
    assert (code, message) == (
        "InvalidParameterValueException",
        "The AWS Config rule you are enabling does not support the specified evaluation modes. "
        "Confirm the evaluation modes for the rule are valid and try again.",
    ), f"PROACTIVE mode on this rule must be refused; got {code!r}: {message!r}"

    code, message = _refusal(lambda: cfg.describe_config_rules(ConfigRuleNames=[rule]))
    assert (code, message) == (
        "NoSuchConfigRuleException",
        "One or more ConfigRules provided in the request are invalid. Please check the configRule names.",
    ), f"the refused rule must not exist; got {code!r}: {message!r}"

    _call(cfg.put_config_rule, ConfigRule=_eni_rule(rule, ["DETECTIVE"]), Tags=[{"Key": "sim2real", "Value": CHECK}])
    rows = _until(
        lambda: _call(cfg.describe_config_rules, ConfigRuleNames=[rule])["ConfigRules"],
        lambda r: r and r[0].get("ConfigRuleState") == "ACTIVE",
        "the DETECTIVE rule becoming ACTIVE",
    )
    assert [m["Mode"] for m in rows[0].get("EvaluationModes", [])] == ["DETECTIVE"], (
        f"the accepted rule evaluates in DETECTIVE mode only; got {rows[0].get('EvaluationModes')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
