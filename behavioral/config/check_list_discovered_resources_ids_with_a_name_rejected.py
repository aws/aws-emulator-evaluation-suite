"""list-discovered-resources-ids-with-a-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-discovered-resources-ids-with-a-name-rejected"
GROUP = "resource-config"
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
_TYPE = "AWS::SNS::Topic"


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


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:config-recorder",
    "resource:account-singleton:config-delivery-channel",
)
def run(ctx) -> None:
    """ListDiscoveredResources refuses a request naming both resource ids and a resource name, while
    the same ids alone and the same name alone are each accepted.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_ListDiscoveredResources.html
    """
    cfg = ctx.client("config")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cfg-lst-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST, Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    _keep_prior_recorders(ctx, cfg)

    recorder = ctx.unique_name("sim2real-cfg-lst-rec-")
    body = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {"allSupported": False, "resourceTypes": [_TYPE]},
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

    topic_id = f"arn:aws:sns:{ctx.region}:{ctx.account}:{ctx.unique_name('sim2real-cfg-lst-topic-')}"
    topic_name = ctx.unique_name("sim2real-cfg-lst-name-")

    by_ids = _throttle_safe(lambda: cfg.list_discovered_resources(resourceType=_TYPE, resourceIds=[topic_id]))
    assert by_ids["resourceIdentifiers"] == [], f"an id filter for a resource never recorded returned {by_ids!r}"
    by_name = _throttle_safe(lambda: cfg.list_discovered_resources(resourceType=_TYPE, resourceName=topic_name))
    assert by_name["resourceIdentifiers"] == [], f"a name filter for a resource never recorded returned {by_name!r}"

    got = _refusal(
        lambda: cfg.list_discovered_resources(resourceType=_TYPE, resourceIds=[topic_id], resourceName=topic_name)
    )
    assert got == (
        "ValidationException",
        "Both Resource ID and Resource Name cannot be specified in the request",
    ), f"ids and a name together gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
