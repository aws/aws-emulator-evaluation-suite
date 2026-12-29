"""tag-resource-fifty-first-export-tag-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-fifty-first-export-tag-rejected"
GROUP = "tagging"
SERVICES = ["bcm-data-exports"]

_TAG_LIMIT = 50


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object the export wrote, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"objects left behind in the bucket: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _tag_map(bdx, arn: str) -> dict[str, str]:
    out: dict[str, str] = {}
    kwargs = {"ResourceArn": arn}
    while True:
        page = bdx.list_tags_for_resource(**kwargs)
        out.update({t["Key"]: t["Value"] for t in page.get("ResourceTags", [])})
        token = page.get("NextToken")
        if not token:
            return out
        kwargs["NextToken"] = token


def _tags_settle(ctx, bdx, arn: str, want: dict[str, str]) -> dict[str, str]:
    """Poll the export's tags until they equal ``want``; return the last read either way."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        seen = _tag_map(bdx, arn)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An export holds at most 50 tags: tagging it up to 50 succeeds, and one more key on top
    of those is refused, leaving the 50 in place.

    Reference: https://docs.aws.amazon.com/cur/latest/userguide/dataexports-edit-export-tags.html
    """
    # TagResource is rated at one request per second; let the SDK absorb a throttle.
    bdx = ctx.client("bcm-data-exports", config=Config(retries={"mode": "standard", "max_attempts": 6}))
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]

    bucket = ctx.unique_name("sim2real-xtag-dest-").lower()
    create_kwargs = {}
    if ctx.region != "us-east-1":
        create_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **create_kwargs)
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DataExportsDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:bcm-data-exports:*:{ctx.account}:export/*"},
            },
        }],
    }))

    export_name = ctx.unique_name("sim2real-xtag-export-").replace(".", "-")
    created = bdx.create_export(
        Export={
            "Name": export_name,
            "DataQuery": {
                "QueryStatement": "SELECT line_item_usage_account_id, line_item_blended_cost "
                                  "FROM COST_AND_USAGE_REPORT",
            },
            "DestinationConfigurations": {"S3Destination": {
                "S3Bucket": bucket,
                "S3Prefix": "cur",
                "S3Region": ctx.region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM",
                    "Format": "PARQUET",
                    "Compression": "PARQUET",
                    "Overwrite": "OVERWRITE_REPORT",
                },
            }},
            "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
        },
        ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ExportArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: bdx.delete_export(ExportArn=a), "ResourceNotFoundException"))

    # The legal neighbour: 49 more keys bring the export to exactly the limit.
    filler = [{"Key": f"cc-{i:02d}", "Value": f"unit-{i:02d}"} for i in range(1, _TAG_LIMIT)]
    bdx.tag_resource(ResourceArn=arn, ResourceTags=filler)
    expected = {"sim2real": CHECK, **{t["Key"]: t["Value"] for t in filler}}
    at_limit = _tags_settle(ctx, bdx, arn, expected)
    assert at_limit == expected, (
        f"after tagging to {_TAG_LIMIT} keys the export lists {len(at_limit)}: "
        f"missing {sorted(set(expected) - set(at_limit))!r}, extra {sorted(set(at_limit) - set(expected))!r}"
    )

    # Re-sending a key the export already holds adds nothing and stays within the limit.
    bdx.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "cc-01", "Value": "unit-renamed"}])
    expected["cc-01"] = "unit-renamed"
    overwritten = _tags_settle(ctx, bdx, arn, expected)
    assert overwritten == expected, f"overwriting one key at the limit left {overwritten!r}"

    code, message = _refusal(
        lambda: bdx.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "cc-50", "Value": "unit-50"}])
    )
    assert code == "ValidationException", f"a 51st tag key was refused with {code!r}: {message!r}"
    want = "The request exceeds the maximum number of tags allowed per resource."
    assert message == want, f"the 51st tag key was refused with message {message!r}, expected {want!r}"

    after = _tag_map(bdx, arn)
    assert after == expected, (
        f"the refused tag changed the export's tags: missing {sorted(set(expected) - set(after))!r}, "
        f"extra {sorted(set(after) - set(expected))!r}"
    )

    # Freeing one slot lets the identical request through: the refusal was the count alone.
    bdx.untag_resource(ResourceArn=arn, ResourceTagKeys=["cc-49"])
    bdx.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "cc-50", "Value": "unit-50"}])
    del expected["cc-49"]
    expected["cc-50"] = "unit-50"
    final = _tags_settle(ctx, bdx, arn, expected)
    assert final == expected, (
        f"after freeing a slot the export lists {len(final)} tags: "
        f"missing {sorted(set(expected) - set(final))!r}, extra {sorted(set(final) - set(expected))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
