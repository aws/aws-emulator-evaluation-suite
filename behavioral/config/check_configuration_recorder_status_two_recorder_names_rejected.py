"""configuration-recorder-status-two-recorder-names-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "configuration-recorder-status-two-recorder-names-rejected"
GROUP = "configuration-recorder"
SERVICES = ["config"]

_KEEP = ("name", "roleARN", "recordingGroup", "recordingMode")


def _throttled(fn, attempts=8):
    """Run ``fn``, backing off on Config's control-plane throttle only."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _gone(undo, *missing):
    """A cleanup running ``undo``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _set_aside_customer_recorders(ctx, cfg):
    """Config keeps one customer-managed recorder per Region: remove any present, restore it after."""
    states = {
        s["name"]: s.get("recording", False)
        for s in _throttled(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
    }
    for rec in _throttled(cfg.describe_configuration_recorders)["ConfigurationRecorders"]:
        if rec.get("servicePrincipal"):
            continue
        body = {k: rec[k] for k in _KEEP if k in rec}
        was_on = states.get(rec["name"], False)

        def _put_back(body=body, was_on=was_on):
            _throttled(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            if was_on:
                _throttled(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=body["name"]))

        if was_on:
            _throttled(lambda n=rec["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
        _throttled(lambda n=rec["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))
        ctx.on_cleanup(_put_back)


def _recorder_role(ctx, iam):
    """A role Config may assume, allowed to read the S3 bucket settings the recorder would record."""
    name = ctx.unique_name("sim2real-cfgrec-role-")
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    reads = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetBucket*", "s3:ListAllMyBuckets"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-buckets", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-buckets"), "NoSuchEntity"
    ))
    return arn


def _put_recorder(cfg, body):
    """PutConfigurationRecorder, waiting out the new role's IAM propagation (InvalidRoleException)."""
    for attempt in range(10):
        try:
            return _throttled(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DescribeConfigurationRecorderStatus selects one recorder by name or by its ARN, and refuses a
    request naming two recorders; once the recorder is deleted its name is a not-found.
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")

    _set_aside_customer_recorders(ctx, cfg)
    role_arn = _recorder_role(ctx, iam)
    name = ctx.unique_name("sim2real-cfgrec-")
    _put_recorder(cfg, {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                           "resourceTypes": ["AWS::S3::Bucket"]},
    })
    ctx.on_cleanup(_gone(
        lambda: _throttled(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name)),
        "NoSuchConfigurationRecorderException",
    ))

    described = _throttled(
        lambda: cfg.describe_configuration_recorders(ConfigurationRecorderNames=[name])
    )["ConfigurationRecorders"]
    assert [r["name"] for r in described] == [name], (
        f"DescribeConfigurationRecorders by name returned {[r.get('name') for r in described]!r}"
    )
    arn = described[0]["arn"]
    assert arn.startswith(f"arn:aws:config:{ctx.region}:{ctx.account}:"), (
        f"the recorder ARN is not in this account and Region: shape {arn.split(':')[:5]!r}"
    )

    by_name = _throttled(
        lambda: cfg.describe_configuration_recorder_status(ConfigurationRecorderNames=[name])
    )["ConfigurationRecordersStatus"]
    assert [(s["name"], s.get("arn"), s["recording"]) for s in by_name] == [(name, arn, False)], (
        f"status by name: expected only the new, never-started recorder, got {by_name!r}"
    )

    by_arn = _throttled(
        lambda: cfg.describe_configuration_recorder_status(Arn=arn)
    )["ConfigurationRecordersStatus"]
    assert [(s["name"], s.get("arn"), s["recording"]) for s in by_arn] == [(name, arn, False)], (
        f"status by Arn: expected the same single recorder, got {by_arn!r}"
    )

    second = ctx.unique_name("sim2real-cfgrec-other-")
    got = _refusal(lambda: cfg.describe_configuration_recorder_status(
        ConfigurationRecorderNames=[name, second]
    ))
    assert got == ("ValidationException", "Only one recorder name may be specified."), f"two recorder names: got {got!r}"

    still = _throttled(
        lambda: cfg.describe_configuration_recorder_status(ConfigurationRecorderNames=[name])
    )["ConfigurationRecordersStatus"]
    assert [s["name"] for s in still] == [name], (
        f"after the refused request the recorder status reads {still!r}"
    )

    _throttled(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name))
    got = _refusal(lambda: cfg.describe_configuration_recorder_status(ConfigurationRecorderNames=[name]))
    assert got == (
        "NoSuchConfigurationRecorderException",
        "The name of the configuration recorder you entered cannot be found. "
        "Verify the configuration recorder name, and try again.",
    ), (
        f"status of the deleted recorder: got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
