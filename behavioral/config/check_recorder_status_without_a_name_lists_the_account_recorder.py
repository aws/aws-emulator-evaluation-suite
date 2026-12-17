"""recorder-status-without-a-name-lists-the-account-recorder."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recorder-status-without-a-name-lists-the-account-recorder"
GROUP = "configuration-recorder"
SERVICES = ["config"]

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
_UNKNOWN = (
    "NoSuchConfigurationRecorderException",
    "The name of the configuration recorder you entered cannot be found. "
    "Verify the configuration recorder name, and try again.",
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


def _status(cfg, **kwargs):
    """{recorder name: status entry} from DescribeConfigurationRecorderStatus."""
    rows = _throttle_safe(lambda: cfg.describe_configuration_recorder_status(**kwargs))
    return {r["name"]: r for r in rows["ConfigurationRecordersStatus"]}


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:config-recorder",
    "resource:account-singleton:config-delivery-channel",
)
def run(ctx) -> None:
    """DescribeConfigurationRecorderStatus with no name returns the account's recorder, the same entry
    a by-name read returns; it accepts one name only and drops the recorder once it is deleted.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/configuration-recorder-view.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cfg-status-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    _keep_prior_recorders(ctx, cfg)

    recorder = ctx.unique_name("sim2real-cfg-status-rec-")
    assert recorder not in _status(cfg), "a recorder that was never created is already listed"

    body = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": ["AWS::SNS::Topic"]},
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

    everything = _status(cfg)
    assert recorder in everything, f"the unnamed read omits the new recorder; it lists {len(everything)} entries"
    entry = everything[recorder]
    assert entry["recording"] is False, f"a never-started recorder reads recording={entry['recording']!r}"
    assert entry["arn"].startswith(f"arn:aws:config:{ctx.region}:{ctx.account}:configuration-recorder/{recorder}/"), (
        "the status entry's arn does not name this recorder in this account and Region"
    )

    named = _status(cfg, ConfigurationRecorderNames=[recorder])
    assert list(named) == [recorder], f"a by-name read returned {sorted(named)!r}"
    assert named[recorder] == entry, f"by-name entry {named[recorder]!r} differs from the unnamed one {entry!r}"
    by_arn = _status(cfg, Arn=entry["arn"])
    assert by_arn == named, f"an Arn read returned {by_arn!r}, expected the by-name entry"

    stranger = ctx.unique_name("sim2real-cfg-status-none-")
    got = _refusal(lambda: cfg.describe_configuration_recorder_status(ConfigurationRecorderNames=[recorder, stranger]))
    assert got == ("ValidationException", "Only one recorder name may be specified."), f"naming two recorders gave {got!r}"
    got = _refusal(lambda: cfg.describe_configuration_recorder_status(ConfigurationRecorderNames=[stranger]))
    assert got == _UNKNOWN, f"naming an unknown recorder gave {got!r}"

    _throttle_safe(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder))
    after = _status(cfg)
    assert recorder not in after, "the deleted recorder is still listed by the unnamed read"
    got = _refusal(lambda: cfg.describe_configuration_recorder_status(ConfigurationRecorderNames=[recorder]))
    assert got == _UNKNOWN, f"a by-name read of the deleted recorder gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
