"""vvd-pk-sk-on-demand-table-round-trip."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-pk-sk-on-demand-table-round-trip"
GROUP = "tagging"
SERVICES = ["dynamodb"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTable's own Tags round-trip through ListTagsOfResource verbatim with no
    TagResource call, and interleave correctly with later TagResource/UntagResource calls
    on a composite-key on-demand table rather than being replaced or protected by them.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_CreateTable.html
    """
    ddb = ctx.client("dynamodb")
    name = ctx.unique_name("sim2real-vvd-tbl-")
    created = {"sim2real": CHECK, "owner": ctx.unique_name("team-")}
    t = _pk_sk_table(ctx, ddb, name, created)
    arn = t["TableArn"]

    got = {tg["Key"]: tg["Value"] for tg in ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]}
    assert got == created, (
        f"ListTagsOfResource read back {got!r} right after CreateTable; expected the CreateTable "
        f"Tags {created!r} verbatim, with no TagResource call made"
    )

    ddb.tag_resource(ResourceArn=arn, Tags=[{"Key": "stage", "Value": "created"}])
    with_extra = _poll_tags(ddb, arn, lambda d: "stage" in d)
    expected = {**created, "stage": "created"}
    assert with_extra == expected, (
        f"TagResource after creation gave {with_extra!r}; expected it to ADD to the CreateTable "
        f"tags {created!r}, giving {expected!r}, not replace them"
    )

    ddb.untag_resource(ResourceArn=arn, TagKeys=["owner"])
    after_untag = _poll_tags(ddb, arn, lambda d: "owner" not in d)
    expected = {"sim2real": CHECK, "stage": "created"}
    assert after_untag == expected, (
        f"UntagResource(['owner']) on a tag set at CreateTable gave {after_untag!r}; expected "
        f"{expected!r} -- a creation-time tag is removable like any other"
    )


def _poll_tags(ddb, arn: str, predicate, *, timeout_s=30.0, interval_s=1.0) -> dict:
    """Poll ListTagsOfResource until predicate(tags) holds; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last: dict = {}
    while time.monotonic() < deadline:
        last = {tg["Key"]: tg["Value"] for tg in ddb.list_tags_of_resource(ResourceArn=arn)["Tags"]}
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"tags never matched the expected condition within {timeout_s}s: {last!r}")


def _drop(ddb, name: str) -> None:
    """Delete a table, waiting out CREATING; a failed delete raises."""
    for _ in range(40):
        try:
            ddb.delete_table(TableName=name)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException":
                raise
            time.sleep(3)
    raise AssertionError(f"table {name} still not deletable after repeated ResourceInUseException")


def _pk_sk_table(ctx, ddb, name: str, tag_pairs: dict) -> dict:
    """The trajectory's table: string PK hash, string SK range, on-demand, tagged at creation.
    Cleanup registered immediately, then waited to ACTIVE with the table_exists waiter."""
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "PK", "AttributeType": "S"},
                              {"AttributeName": "SK", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"},
                   {"AttributeName": "SK", "KeyType": "RANGE"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": k, "Value": v} for k, v in tag_pairs.items()])
    ctx.on_cleanup(lambda: _drop(ddb, name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return ddb.describe_table(TableName=name)["Table"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
