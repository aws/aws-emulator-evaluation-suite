"""describe-configuration-recorders-two-names-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-configuration-recorders-two-names-rejected"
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


def _refusal(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DescribeConfigurationRecorders refuses a request naming two recorders; with no name it lists
    the customer-managed recorder, which carries no service principal, and naming that recorder
    returns only it.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    own = _hold_recorder(ctx, cfg, iam)

    unnamed = {r["name"]: r for r in _call(cfg.describe_configuration_recorders)["ConfigurationRecorders"]}
    assert own in unnamed, f"no names given must return the customer-managed recorder; got {len(unnamed)} recorder(s)"
    assert not unnamed[own].get("servicePrincipal"), (
        f"the customer-managed recorder carries no service principal; got {unnamed[own].get('servicePrincipal')!r}"
    )

    second = ctx.unique_name("sim2real-cfgrec-other-")
    code, message = _refusal(lambda: cfg.describe_configuration_recorders(ConfigurationRecorderNames=[own, second]))
    assert (code, message) == ("ValidationException", "Only one recorder name may be specified."), (
        f"two recorder names must be refused; got {code!r}: {message!r}"
    )

    named = _call(cfg.describe_configuration_recorders, ConfigurationRecorderNames=[own])["ConfigurationRecorders"]
    assert [r["name"] for r in named] == [own], f"naming one recorder returns only it; got {len(named)} recorder(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
