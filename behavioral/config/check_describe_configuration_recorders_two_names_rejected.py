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

# A service principal AWS Config accepts for a service-linked recorder a customer creates.
_LINKED_PRINCIPAL = "observabilityadmin.amazonaws.com"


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


def _refusal(fn):
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _linked_recorder(ctx, cfg):
    """Create the service-linked recorder for _LINKED_PRINCIPAL; return its (arn, name)."""
    made = _call(lambda: cfg.put_service_linked_configuration_recorder(ServicePrincipal=_LINKED_PRINCIPAL))
    ctx.on_cleanup(
        _teardown(
            lambda: _call(lambda: cfg.delete_service_linked_configuration_recorder(ServicePrincipal=_LINKED_PRINCIPAL)),
            "NoSuchConfigurationRecorderException",
        )
    )
    arn, name = made["Arn"], made["Name"]
    assert isinstance(name, str) and 1 <= len(name) <= 256 and name.startswith("AWSConfigurationRecorderFor"), (
        f"Config names a service-linked recorder AWSConfigurationRecorderFor..., 1-256 characters; got {name!r}"
    )
    assert re.fullmatch(rf"arn:[^:]+:config:{re.escape(ctx.region)}:{ctx.account}:configuration-recorder/{re.escape(name)}/[A-Za-z0-9]+", arn), (
        f"the service-linked recorder ARN must name its Region, account and name; got one of length {len(arn)}"
    )
    return arn, name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control", "resource:account-singleton:config-recorder", "resource:account-singleton:config-service-linked-recorder")
def run(ctx) -> None:
    """DescribeConfigurationRecorders refuses a request naming two recorders, while one naming a
    single recorder or a service principal returns only that recorder, and one naming none
    returns the customer-managed recorder and leaves out a service-linked one.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    own = _hold_recorder(ctx, cfg, iam)
    linked_arn, linked = _linked_recorder(ctx, cfg)

    def by_principal():
        return _call(cfg.describe_configuration_recorders, ServicePrincipal=_LINKED_PRINCIPAL)[
            "ConfigurationRecorders"
        ]

    found = _until(by_principal, lambda rows: len(rows) == 1, "the service-linked recorder readable by its principal")
    assert found[0]["name"] == linked and found[0].get("arn") == linked_arn, (
        "naming the service principal must return the service-linked recorder that was created"
    )
    assert found[0].get("servicePrincipal") == _LINKED_PRINCIPAL, (
        f"the service-linked recorder names {_LINKED_PRINCIPAL!r}; got {found[0].get('servicePrincipal')!r}"
    )

    unnamed = {r["name"]: r for r in _call(cfg.describe_configuration_recorders)["ConfigurationRecorders"]}
    assert own in unnamed, f"no names given must return the customer-managed recorder; got {len(unnamed)} recorder(s)"
    assert linked not in unnamed, "no names given must leave the service-linked recorder out"
    assert not unnamed[own].get("servicePrincipal"), (
        f"the customer-managed recorder carries no service principal; got {unnamed[own].get('servicePrincipal')!r}"
    )

    code, message = _refusal(lambda: cfg.describe_configuration_recorders(ConfigurationRecorderNames=[own, linked]))
    assert (code, message) == ("ValidationException", "Only one recorder name may be specified."), (
        f"two recorder names must be refused; got {code!r}: {message!r}"
    )

    named = _call(cfg.describe_configuration_recorders, ConfigurationRecorderNames=[own])["ConfigurationRecorders"]
    assert [r["name"] for r in named] == [own], f"naming one recorder returns only it; got {len(named)} recorder(s)"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
