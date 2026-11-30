"""list-exports-max-results-above-limit-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-exports-max-results-above-limit-rejected"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]

PAGE_LIMIT = 300


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListExports refuses MaxResults one past its 300 limit, while pages of one and of 300 chained
    by the tokens it issues reach each of the caller's new exports exactly once.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_bcm-data-exports_ListExports.html
    """
    exports = ctx.client("bcm-data-exports")
    bucket = _make_destination(ctx)
    # Export ARNs live in us-east-1 whatever Region the client is in.
    arn_prefix = f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/"
    mine = {}
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-pg-{label}-")
        arn = exports.create_export(
            Export=_definition(ctx, name, bucket, label),
            ResourceTags=[{"Key": "sim2real", "Value": CHECK}],
        )["ExportArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: exports.delete_export(ExportArn=a),
                                 "ResourceNotFoundException"))
        assert arn.startswith(arn_prefix) and len(arn) > len(arn_prefix), (
            f"CreateExport returned ARN {arn!r}, expected one under {arn_prefix!r}"
        )
        mine[arn] = name

    # The limit itself is accepted: a full walk at 300 per page, polled until both new exports are listed.
    pages = _poll_walk(exports, PAGE_LIMIT, mine, stop_when_found=False, max_pages=None)
    oversized = [len(p) for p in pages if len(p) > PAGE_LIMIT]
    assert not oversized, f"MaxResults={PAGE_LIMIT} returned pages of sizes {oversized!r}"
    _assert_listed_once(pages, mine, PAGE_LIMIT)

    # Pages of one, walked until both new exports are reached; the full listing above bounds the
    # number of pages a walk of one item per page may take.
    listed_total = sum(len(p) for p in pages)
    pages = _poll_walk(exports, 1, mine, stop_when_found=True, max_pages=listed_total + 5)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned pages of sizes {oversized!r}"
    _assert_listed_once(pages, mine, 1)

    # The refused input: one past the limit.
    code, message = _refusal(lambda: exports.list_exports(MaxResults=PAGE_LIMIT + 1))
    expected = (
        f"1 validation error detected: Value '{PAGE_LIMIT + 1}' at 'maxResults' failed to satisfy "
        f"constraint: Member must have value less than or equal to {PAGE_LIMIT}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"MaxResults={PAGE_LIMIT + 1} answered {code!r} with message {message!r}"
    )


def _assert_listed_once(pages, mine, size):
    for arn, name in mine.items():
        hits = [e for page in pages for e in page if e["ExportArn"] == arn]
        assert len(hits) == 1, (
            f"export {name!r} appeared {len(hits)} times across {len(pages)} pages of {size}"
        )
        assert hits[0]["ExportName"] == name, (
            f"listed name {hits[0]['ExportName']!r} differs from created name {name!r}"
        )


def _poll_walk(exports, size, mine, stop_when_found, max_pages):
    """A token-chained walk at MaxResults=size, repeated until every export in mine is listed."""
    deadline = time.monotonic() + 60
    while True:
        pages = _walk(exports, size, mine, stop_when_found, max_pages)
        listed = {e["ExportArn"] for page in pages for e in page}
        if set(mine) <= listed:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(f"after 60 s, {len(set(mine) - listed)} of the new exports are unlisted")
        time.sleep(2)


def _walk(exports, size, mine, stop_when_found, max_pages):
    """Pages of ListExports at MaxResults=size, followed through NextToken until the last page, or
    until every export in mine is listed when stop_when_found; a reissued token fails the walk."""
    pages, token, issued, listed = [], None, set(), set()
    while True:
        if max_pages is not None and len(pages) >= max_pages:
            raise AssertionError(f"ListExports at MaxResults={size} took more than {max_pages} pages")
        kwargs = {"MaxResults": size}
        if token:
            kwargs["NextToken"] = token
        resp = exports.list_exports(**kwargs)
        pages.append(resp["Exports"])
        listed.update(e["ExportArn"] for e in resp["Exports"])
        token = resp.get("NextToken")
        if not token or (stop_when_found and set(mine) <= listed):
            return pages
        if token in issued:
            raise AssertionError(f"ListExports at MaxResults={size} reissued a NextToken after {len(pages)} pages")
        issued.add(token)


def _refusal(call):
    """The (code, message) of the error ``call`` raises; a success fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {len(resp.get('Exports', []))} exports")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors", [])
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) in the destination bucket were not deleted")
    s3.delete_bucket(Bucket=bucket)


def _make_destination(ctx):
    """A bucket of the check's own carrying the delivery policy the Data Exports guide requires."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-pgdest-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    statement = {
        "Sid": "AllowDataExportsDelivery",
        "Effect": "Allow",
        "Principal": {"Service": "bcm-data-exports.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {
            # Export ARNs live in us-east-1 whatever Region the bucket is in.
            "ArnLike": {"aws:SourceArn": f"arn:aws:bcm-data-exports:us-east-1:{ctx.account}:export/*"},
            "StringEquals": {"aws:SourceAccount": ctx.account},
        },
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))
    return bucket


def _definition(ctx, name, bucket, label):
    return {
        "Name": name,
        "Description": "sim2real paging export",
        "DataQuery": {
            "QueryStatement": "SELECT line_item_usage_account_id, line_item_blended_cost FROM COST_AND_USAGE_REPORT",
        },
        "DestinationConfigurations": {
            "S3Destination": {
                "S3Bucket": bucket,
                "S3Prefix": f"paging/{label}",
                "S3Region": ctx.region,
                "S3OutputConfigurations": {
                    "OutputType": "CUSTOM",
                    "Format": "PARQUET",
                    "Compression": "PARQUET",
                    "Overwrite": "CREATE_NEW_REPORT",
                },
            }
        },
        "RefreshCadence": {"Frequency": "SYNCHRONOUS"},
    }


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
