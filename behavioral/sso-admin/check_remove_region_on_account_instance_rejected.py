"""remove-region-on-account-instance-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-region-on-account-instance-rejected"
GROUP = "region-replication"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = re.compile(r"^arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}$")
# Well-formed for RegionName, yet no Region by this name exists, so nothing can be removed.
_ABSENT_REGION = "qq-nowhere-7"
_NOT_FOR_ACCOUNT_INSTANCES = "This operation is not supported for account instances of IAM Identity Center."


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """RemoveRegion on an account instance of IAM Identity Center is refused with a
    ValidationException, and the primary Region record reads back exactly as before.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_RemoveRegion.html
    Reference: https://docs.aws.amazon.com/singlesignon/latest/userguide/multi-region-iam-identity-center.html
    """
    sso = ctx.client("sso-admin")

    instance_arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-rm-"),
        ClientToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["InstanceArn"]
    ctx.on_cleanup(lambda arn=instance_arn: _delete_and_wait(ctx, sso, arn))
    assert _INSTANCE_ARN.match(instance_arn), f"instance ARN shape: {instance_arn!r}"

    _wait_for_status(ctx, sso, instance_arn, "ACTIVE")

    # Control: the primary Region record is readable on its own and through the listing.
    record = sso.describe_region(InstanceArn=instance_arn, RegionName=ctx.region)
    assert record.get("RegionName") == ctx.region, f"DescribeRegion answered {record!r}"
    assert record.get("IsPrimaryRegion") is True, f"primary flag on the Region record: {record!r}"
    listed_before = _region_records(sso, instance_arn)
    assert len(listed_before) == 1, f"a new account instance should list one Region, got {listed_before!r}"

    try:
        accepted = sso.remove_region(InstanceArn=instance_arn, RegionName=_ABSENT_REGION)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"RemoveRegion was accepted on an account instance: {accepted!r}")
    assert code == "ValidationException", f"RemoveRegion error code {code!r} ({message!r})"
    assert message == _NOT_FOR_ACCOUNT_INSTANCES, f"RemoveRegion error message {message!r}"

    # Nothing moved: the same single primary record, with its original added date and status.
    listed_after = _region_records(sso, instance_arn)
    assert listed_after == listed_before, f"Region list changed: {listed_before!r} -> {listed_after!r}"
    assert listed_after[0].get("Status") == "ACTIVE", f"primary Region status {listed_after[0]!r}"
    status = sso.describe_instance(InstanceArn=instance_arn).get("Status")
    assert status == "ACTIVE", f"instance status after the refused RemoveRegion: {status!r}"


def _region_records(sso, instance_arn):
    records = []
    token = None
    while True:
        kwargs = {"InstanceArn": instance_arn}
        if token:
            kwargs["NextToken"] = token
        page = sso.list_regions(**kwargs)
        records.extend(page.get("Regions", []))
        token = page.get("NextToken")
        if not token:
            return records


def _wait_for_status(ctx, sso, instance_arn, wanted):
    budget = max(30.0, min(240.0, (ctx.time_left() or 240.0) - 90.0))
    started = time.monotonic()
    seen = None
    while time.monotonic() - started < budget:
        seen = sso.describe_instance(InstanceArn=instance_arn).get("Status")
        if seen == wanted:
            return
        if seen == "CREATE_FAILED":
            raise AssertionError("the new instance failed to create")
        time.sleep(2)
    raise AssertionError(f"instance never reached {wanted!r}; it was {seen!r}")


def _delete_and_wait(ctx, sso, instance_arn):
    """Delete the instance, then poll ListInstances until it is gone."""
    try:
        sso.delete_instance(InstanceArn=instance_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    budget = max(20.0, (ctx.time_left() or 120.0) - 5.0)
    started = time.monotonic()
    while True:
        still = any(
            item.get("InstanceArn") == instance_arn
            for page in sso.get_paginator("list_instances").paginate()
            for item in page.get("Instances", [])
        )
        if not still:
            return
        if time.monotonic() - started > budget:
            raise AssertionError("the deleted instance still appears in ListInstances")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
