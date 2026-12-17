"""describe-recorder-status-naming-two-recorders-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-recorder-status-naming-two-recorders-rejected"
GROUP = "recorder"
SERVICES = ["config"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "config.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_READ_BUCKETS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListAllMyBuckets"],
                   "Resource": "*"}],
}
_UNKNOWN_RECORDER = (
    "The name of the configuration recorder you entered cannot be found. "
    "Verify the configuration recorder name, and try again."
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *gone):
    """A cleanup that runs ``undo`` and accepts only the codes meaning the resource is gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _own_recorders(cfg):
    return [r for r in cfg.describe_configuration_recorders()["ConfigurationRecorders"]
            if not r.get("servicePrincipal")]


def _hold_recorder_slot(ctx, cfg):
    """One customer recorder fits per Region: note the one present, free the slot, put it back."""
    before = _own_recorders(cfg)
    running = {s["name"] for s in cfg.describe_configuration_recorder_status()[
        "ConfigurationRecordersStatus"] if s.get("recording")}
    kept = ("name", "roleARN", "recordingGroup", "recordingMode")

    def _put_back():
        names = {r["name"] for r in before}
        for r in _own_recorders(cfg):
            if r["name"] not in names:
                cfg.stop_configuration_recorder(ConfigurationRecorderName=r["name"])
                cfg.delete_configuration_recorder(ConfigurationRecorderName=r["name"])
        for r in before:
            cfg.put_configuration_recorder(
                ConfigurationRecorder={k: v for k, v in r.items() if k in kept})
            if r["name"] in running:
                cfg.start_configuration_recorder(ConfigurationRecorderName=r["name"])

    ctx.on_cleanup(_put_back)
    for r in before:
        cfg.stop_configuration_recorder(ConfigurationRecorderName=r["name"])
        cfg.delete_configuration_recorder(ConfigurationRecorderName=r["name"])


def _put_recorder(cfg, name, role_arn):
    """Create the recorder, waiting out the new role's propagation for at most ten tries."""
    body = {"name": name, "roleARN": role_arn,
            "recordingGroup": {"allSupported": False, "includeGlobalResourceTypes": False,
                               "resourceTypes": ["AWS::S3::Bucket"]}}
    for attempt in range(10):
        try:
            return cfg.put_configuration_recorder(ConfigurationRecorder=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "resource:account-singleton:config-recorder")
def run(ctx) -> None:
    """DescribeConfigurationRecorderStatus with no name lists the Region's recorders, ours among
    them, and with one name returns just it; naming two recorders is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/configuration-recorder-view.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")
    _hold_recorder_slot(ctx, cfg)

    role = ctx.unique_name("sim2real-recorder-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-buckets",
                        PolicyDocument=json.dumps(_READ_BUCKETS))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-buckets"), "NoSuchEntity"))

    recorder = ctx.unique_name("sim2real-recorder-")
    _put_recorder(cfg, recorder, role_arn)
    ctx.on_cleanup(_teardown(
        lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
        "NoSuchConfigurationRecorderException"))

    every = cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    ours = [s for s in every if s["name"] == recorder]
    assert len(ours) == 1, f"the unnamed status lists {len(ours)} entries for the new recorder"
    assert ours[0]["recording"] is False, f"a recorder never started reports {ours[0]!r}"

    named = cfg.describe_configuration_recorder_status(
        ConfigurationRecorderNames=[recorder])["ConfigurationRecordersStatus"]
    assert [s["name"] for s in named] == [recorder], (
        f"naming one recorder returned {len(named)} entries"
    )
    assert named[0] == ours[0], f"the named entry {named[0]!r} differs from the listed {ours[0]!r}"

    second = ctx.unique_name("sim2real-recorder-other-")
    got = _refusal(lambda: cfg.describe_configuration_recorder_status(
        ConfigurationRecorderNames=[recorder, second]))
    assert got == ("ValidationException", "Only one recorder name may be specified."), f"naming two recorders answered {got!r}"

    cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder)
    gone = _refusal(lambda: cfg.describe_configuration_recorder_status(
        ConfigurationRecorderNames=[recorder]))
    assert gone == ("NoSuchConfigurationRecorderException", _UNKNOWN_RECORDER), (
        f"the deleted recorder's status answered {gone!r}"
    )
    after = cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    assert recorder not in {s["name"] for s in after}, "the deleted recorder still lists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
