"""refused-notifications-calls-are-audited-with-their-error-code."""
from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-notifications-calls-are-audited-with-their-error-code"
GROUP = "audit"
SERVICES = ["cloudtrail", "notifications"]

# CloudTrail documents no delivery bound for Event history ("about 5 minutes on average").
_DELIVERY_BUDGET_S = 900.0
_POLL_S = 2.0
_POLL_CAP_S = 30.0
_SOURCE = "notifications.amazonaws.com"


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _own_configuration_names(notif, name):
    """Names equal to ``name`` among every NotificationConfiguration, paged to the end."""
    found, token = [], None
    while True:
        page = notif.list_notification_configurations(**({"nextToken": token} if token else {}))
        found += [c["name"] for c in page["notificationConfigurations"] if c["name"] == name]
        token = page.get("nextToken")
        if not token:
            return found


def _audited(ct, start, wanted, ctx):
    """CloudTrail records of this service since ``start``, keyed by the ``wanted`` match keys."""
    left = ctx.time_left()
    cap = _DELIVERY_BUDGET_S if left is None else max(5.0, min(_DELIVERY_BUDGET_S, left - 60.0))
    deadline = time.monotonic() + cap
    pause = _POLL_S
    seen = {}
    while True:
        token = None
        while True:
            kwargs = {
                "LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": _SOURCE}],
                "StartTime": start,
            }
            if token:
                kwargs["NextToken"] = token
            page = ct.lookup_events(**kwargs)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                params = record.get("requestParameters") or {}
                for key, (name, field, value) in wanted.items():
                    if record.get("eventName") == name and params.get(field) == value:
                        seen[key] = record
            token = page.get("NextToken")
            if not token:
                break
        if set(seen) == set(wanted) or time.monotonic() >= deadline:
            return seen
        time.sleep(pause)
        pause = min(pause * 2, _POLL_CAP_S)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateChannel and ListChannels on an unknown configuration (ResourceNotFoundException)
    and CreateNotificationConfiguration with an off-pattern name (ValidationException) each
    leave a CloudTrail record carrying that errorCode; an accepted list call records none.
    """
    # The User Notifications control plane is served from us-east-1 only, and its CloudTrail
    # records are written in that Region.
    notif = ctx.client("notifications", region="us-east-1")
    ct = ctx.client("cloudtrail", region="us-east-1")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    suffix = hashlib.sha256(ctx.unique_name("sim2real-xsvc-").encode()).hexdigest()
    config_arn = f"arn:{partition}:notifications::{ctx.account}:configuration/{suffix[:27]}"
    channel_arn = (
        f"arn:{partition}:notifications-contacts::{ctx.account}:emailcontact/{suffix[27:54]}"
    )
    bad_name = f"sim2real xsvc {suffix[:12]}"
    start = datetime.now(timezone.utc) - timedelta(seconds=30)

    listed = notif.list_notification_configurations(channelArn=channel_arn)
    assert listed["notificationConfigurations"] == [], (
        f"a channel that was never created filtered to {listed['notificationConfigurations']!r}"
    )

    assoc = _error(
        lambda: notif.associate_channel(arn=channel_arn, notificationConfigurationArn=config_arn)
    )
    missing = (
        "ResourceNotFoundException",
        f"notification configuration with arn {config_arn} not found",
    )
    assert assoc == missing, f"AssociateChannel refusal was {assoc!r}, expected {missing!r}"

    chans = _error(lambda: notif.list_channels(notificationConfigurationArn=config_arn))
    assert chans == missing, f"ListChannels refusal was {chans!r}, expected {missing!r}"

    def _create_bad():
        made = notif.create_notification_configuration(
            name=bad_name, description="sim2real refused-name audit check"
        )
        ctx.on_cleanup(lambda a=made["arn"]: notif.delete_notification_configuration(arn=a))
        return made

    create = _error(_create_bad)
    off_pattern = (
        "ValidationException",
        "1 validation error detected: Value at 'name' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [A-Za-z0-9_\\-]+",
    )
    assert create == off_pattern, (
        f"CreateNotificationConfiguration refusal was {create!r}, expected {off_pattern!r}"
    )
    leaked = _own_configuration_names(notif, bad_name)
    assert leaked == [], f"the refused name still lists as a configuration: {leaked!r}"

    wanted = {
        "control": ("ListNotificationConfigurations", "channelArn", channel_arn),
        "associate": ("AssociateChannel", "notificationConfigurationArn", config_arn),
        "list": ("ListChannels", "notificationConfigurationArn", config_arn),
        "create": ("CreateNotificationConfiguration", "name", bad_name),
    }
    seen = _audited(ct, start, wanted, ctx)
    assert set(seen) == set(wanted), (
        f"CloudTrail recorded {sorted(seen)!r} of {sorted(wanted)!r} within the delivery budget"
    )

    expected = {
        "control": (None, True),
        "associate": (assoc[0], False),
        "list": (chans[0], True),
        "create": (create[0], False),
    }
    for key, (code, read_only) in expected.items():
        record = seen[key]
        got = (record.get("eventSource"), record.get("awsRegion"), record.get("errorCode"),
               record.get("readOnly"), record.get("recipientAccountId"))
        want = (_SOURCE, notif.meta.region_name, code, read_only, ctx.account)
        assert got == want, f"{wanted[key][0]} record has {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
