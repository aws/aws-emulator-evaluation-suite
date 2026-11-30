"""ddb-ltr-tag-resource-with-another-regions-table-arn-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ddb-ltr-tag-resource-with-another-regions-table-arn-rejected"
GROUP = "table-inventory-region-sweep"
SERVICES = ["dynamodb", "ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource sent to one region with another enabled region's table ARN is a ValidationException
    that tags neither that table nor the same-named table at the endpoint it reached; the identical
    call in the ARN's own region tags it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TagResource.html
    """
    primary, secondary = ctx.region, _other_region(ctx)
    enabled = {r["RegionName"] for r in ctx.client("ec2").describe_regions()["Regions"]}
    assert secondary in enabled, f"DescribeRegions' enabled set {sorted(enabled)!r} omits {secondary!r}"

    here = ctx.client("dynamodb")
    there = ctx.client("dynamodb", region=secondary)
    name = ctx.unique_name("sim2real-ddb-ltr-xtag-")
    _create(ctx, there, name)
    _create(ctx, here, name)
    arn = _active(there, name)["TableArn"]
    twin_arn = _active(here, name)["TableArn"]
    assert arn.split(":")[3] == secondary and twin_arn.split(":")[3] == primary, (
        f"the two same-named tables report ARN regions {arn.split(':')[3]!r} / {twin_arn.split(':')[3]!r}, "
        f"expected {secondary!r} / {primary!r}"
    )

    # Positive control: tagging the foreign table in its own region works and becomes visible.
    there.tag_resource(ResourceArn=arn, Tags=[{"Key": "sim2real-own", "Value": "control"}])
    _poll_tags(there, arn, lambda t: t.get("sim2real-own") == "control", "the control tag")

    probe = [{"Key": "sim2real-xregion", "Value": "probe"}]
    got = _refusal(lambda: here.tag_resource(ResourceArn=arn, Tags=probe))
    want = ("ValidationException", f"Invalid TableArn: Invalid ResourceArn provided as input {arn}")
    assert got == want, f"TagResource in {primary} with the {secondary} table's ARN answered {got!r}, expected {want!r}"

    # A later marker tag bounds the absence: once it is visible, the refused tag would be too.
    there.tag_resource(ResourceArn=arn, Tags=[{"Key": "sim2real-marker", "Value": "after"}])
    seen = _poll_tags(there, arn, lambda t: t.get("sim2real-marker") == "after", "the marker tag")
    assert "sim2real-xregion" not in seen, f"the refused tag landed on the {secondary} table: {seen!r}"
    here.tag_resource(ResourceArn=twin_arn, Tags=[{"Key": "sim2real-marker", "Value": "after"}])
    twin = _poll_tags(here, twin_arn, lambda t: t.get("sim2real-marker") == "after", "the twin marker tag")
    assert "sim2real-xregion" not in twin, f"the refused tag landed on the same-named {primary} table: {twin!r}"

    there.tag_resource(ResourceArn=arn, Tags=probe)
    final = _poll_tags(there, arn, lambda t: t.get("sim2real-xregion") == "probe", "the re-sent tag")
    assert {k: final.get(k) for k in ("sim2real-own", "sim2real-marker", "sim2real-xregion")} == {
        "sim2real-own": "control", "sim2real-marker": "after", "sim2real-xregion": "probe"}, (
        f"after the identical TagResource in {secondary} the table's tags are {final!r}"
    )


# ===== helpers =====
_KEY = {"AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}],
        "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}]}


def _create(ctx, ddb, name: str) -> dict:
    """Create a tagged one-key on-demand table and register its delete straight after."""
    resp = ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                            Tags=[{"Key": "sim2real-check", "Value": CHECK}], **_KEY)
    ctx.on_cleanup(lambda: _drop(ddb, name))
    return resp


def _drop(ddb, name: str) -> None:
    """Teardown: wait out CREATING, then delete; anything but not-found raises."""
    from botocore.exceptions import ClientError

    try:
        status = ddb.describe_table(TableName=name)["Table"]["TableStatus"]
        if status == "DELETING":
            return
        if status != "ACTIVE":
            ddb.get_waiter("table_exists").wait(TableName=name,
                                                WaiterConfig={"Delay": 2, "MaxAttempts": 90})
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active(ddb, name: str) -> dict:
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return ddb.describe_table(TableName=name)["Table"]


def _tags(ddb, arn: str) -> dict:
    """Every tag on the resource, following NextToken."""
    out, kw = {}, {"ResourceArn": arn}
    while True:
        page = ddb.list_tags_of_resource(**kw)
        out.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


def _poll_tags(ddb, arn: str, ok, what: str, timeout_s: float = 60.0) -> dict:
    """ListTagsOfResource reflects TagResource eventually; poll until ok(tags), raise on timeout."""
    deadline, last = time.monotonic() + timeout_s, None
    while time.monotonic() < deadline:
        last = _tags(ddb, arn)
        if ok(last):
            return last
        time.sleep(2)
    raise AssertionError(f"{what} never became visible within {timeout_s:.0f}s; last tags {last!r}")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; an AssertionError when it succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _other_region(ctx) -> str:
    """The scenario's second region: us-east-1, unless the check already runs there."""
    # Region-pinned: both are default-enabled regions, so the pair needs no opt-in.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
