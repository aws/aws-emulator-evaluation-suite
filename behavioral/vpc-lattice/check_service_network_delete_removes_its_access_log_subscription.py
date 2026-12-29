"""service-network-delete-removes-its-access-log-subscription."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-network-delete-removes-its-access-log-subscription"
GROUP = "access-logs"
SERVICES = ["vpc-lattice"]

_NOT_FOUND = "ResourceNotFoundException"


def _stop_at(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 30.0)))


def _ignore_absent(fn, *codes: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _subscriptions_on(lattice, resource_id: str) -> dict[str, str]:
    """subscription id -> destination ARN for every access log subscription on the resource."""
    out: dict[str, str] = {}
    for page in lattice.get_paginator("list_access_log_subscriptions").paginate(
        resourceIdentifier=resource_id
    ):
        for item in page["items"]:
            out[item["id"]] = item["destinationArn"]
    return out


def _delivery_principals(s3, bucket: str) -> set[str]:
    try:
        doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return set()
        raise
    found: set[str] = set()
    for statement in doc.get("Statement", []):
        service = statement.get("Principal", {}).get("Service", [])
        found.update([service] if isinstance(service, str) else service)
    return found


@tags("axis:happy-path", "concern:representation", "cap:c1", "plane:control")
def run(ctx) -> None:
    """An access log subscription on a service network reads back and follows an update, and
    deleting the service network deletes the subscription with it.

    Reference: https://docs.aws.amazon.com/vpc-lattice/latest/ug/delete-service-network.html
    Reference: https://docs.aws.amazon.com/vpc-lattice/latest/ug/monitoring-access-logs.html
    """
    lattice = ctx.client("vpc-lattice")
    s3 = ctx.client("s3")
    label = ctx.unique_name("sim2real-snals-").lower()

    bucket_args = {"Bucket": label}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_ignore_absent(lambda: _empty_and_drop_bucket(s3, label), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=label, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    network = lattice.create_service_network(name=label, tags={"sim2real": CHECK})
    net_id = network["id"]
    ctx.on_cleanup(_ignore_absent(
        lambda: lattice.delete_service_network(serviceNetworkIdentifier=net_id), _NOT_FOUND
    ))
    assert re.fullmatch(r"sn-[0-9a-z]{17}", net_id), f"service network id {net_id!r}"

    partition = network["arn"].split(":")[1]
    net_arn = rf"arn:{partition}:vpc-lattice:{ctx.region}:{ctx.account}:servicenetwork/{net_id}"
    assert re.fullmatch(net_arn, network["arn"]), f"service network ARN {network['arn']!r}"
    bucket_arn = f"arn:{partition}:s3:::{label}"
    sub = lattice.create_access_log_subscription(
        resourceIdentifier=net_id, destinationArn=bucket_arn, tags={"sim2real": CHECK}
    )
    sub_id = sub["id"]
    ctx.on_cleanup(_ignore_absent(
        lambda: lattice.delete_access_log_subscription(accessLogSubscriptionIdentifier=sub_id),
        _NOT_FOUND,
    ))
    assert re.fullmatch(r"als-[0-9a-z]{17}", sub_id), f"access log subscription id {sub_id!r}"
    sub_arn = (
        rf"arn:{partition}:vpc-lattice:{ctx.region}:{ctx.account}"
        rf":accesslogsubscription/{sub_id}"
    )
    assert re.fullmatch(sub_arn, sub["arn"]), f"access log subscription ARN {sub['arn']!r}"

    read = lattice.get_access_log_subscription(accessLogSubscriptionIdentifier=sub_id)
    assert read["resourceId"] == net_id and read["resourceArn"] == network["arn"], (
        f"subscription points at {read['resourceId']!r} / {read['resourceArn']!r}"
    )
    assert read["destinationArn"] == bucket_arn, f"destination read back as {read['destinationArn']!r}"
    listed = _subscriptions_on(lattice, net_id)
    assert listed == {sub_id: bucket_arn}, f"network lists access log subscriptions {listed!r}"

    end = _stop_at(ctx, 60.0)
    principals = _delivery_principals(s3, label)
    while "delivery.logs.amazonaws.com" not in principals and time.monotonic() < end:
        time.sleep(2)
        principals = _delivery_principals(s3, label)
    assert "delivery.logs.amazonaws.com" in principals, (
        f"the destination bucket policy grants services {sorted(principals)!r}"
    )

    prefixed = f"{bucket_arn}/lattice-logs"
    lattice.update_access_log_subscription(
        accessLogSubscriptionIdentifier=sub_id, destinationArn=prefixed
    )
    end = _stop_at(ctx, 60.0)
    current = lattice.get_access_log_subscription(accessLogSubscriptionIdentifier=sub_id)
    while current["destinationArn"] != prefixed and time.monotonic() < end:
        time.sleep(2)
        current = lattice.get_access_log_subscription(accessLogSubscriptionIdentifier=sub_id)
    assert current["destinationArn"] == prefixed, (
        f"after the update the destination reads {current['destinationArn']!r}"
    )
    assert current["id"] == sub_id and current["resourceId"] == net_id, (
        f"the update replaced the subscription: {current['id']!r} on {current['resourceId']!r}"
    )

    lattice.delete_service_network(serviceNetworkIdentifier=net_id)
    end = _stop_at(ctx, 240.0)
    while True:
        try:
            lattice.get_access_log_subscription(accessLogSubscriptionIdentifier=sub_id)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            message = exc.response["Error"].get("Message", "")
            break
        assert time.monotonic() < end, "the subscription still reads after its network was deleted"
        time.sleep(2)
    assert code == _NOT_FOUND, f"reading the cascaded subscription gave {code!r}: {message!r}"
    expected = f"AccessLogSubscription {sub_id} cannot be found."
    assert message == expected, f"not-found message was {message!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
