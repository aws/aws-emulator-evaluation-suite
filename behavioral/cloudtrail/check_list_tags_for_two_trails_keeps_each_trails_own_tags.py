"""list-tags-for-two-trails-keeps-each-trails-own-tags."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-for-two-trails-keeps-each-trails-own-tags"
GROUP = "tagging"
SERVICES = ["cloudtrail"]


def _teardown(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        items = page.get("Versions", []) + page.get("DeleteMarkers", [])
        if items:
            s3.delete_objects(
                Bucket=bucket,
                Delete={"Objects": [{"Key": i["Key"], "VersionId": i["VersionId"]} for i in items]},
            )
    s3.delete_bucket(Bucket=bucket)


def _shared_bucket(ctx, s3, trail_arns: list) -> str:
    """One private bucket CloudTrail may deliver into for exactly the given trails."""
    bucket = ctx.unique_name("sim2real-cttag-").lower()
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **config)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    only_these = {"aws:SourceArn": trail_arns}
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:GetBucketAcl",
                    "Resource": f"arn:aws:s3:::{bucket}",
                    "Condition": {"StringEquals": only_these},
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:PutObject",
                    "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{ctx.account}/*",
                    "Condition": {
                        "StringEquals": {**only_these, "s3:x-amz-acl": "bucket-owner-full-control"}
                    },
                },
            ],
        }),
    )
    return bucket


def _new_trail(ct, name: str, bucket: str, tag_list: list) -> str:
    """Create the trail with its tags, waiting out bucket-policy propagation; returns its ARN."""
    delay = 1
    for attempt in range(8):
        try:
            return ct.create_trail(Name=name, S3BucketName=bucket, TagsList=tag_list)["TrailARN"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16)
    raise AssertionError("unreachable")


def _tag_lists(ct, arns: list) -> dict:
    """ResourceId -> TagsList across every ListTags page."""
    found: dict = {}
    token = None
    while True:
        kwargs = {"ResourceIdList": arns}
        if token:
            kwargs["NextToken"] = token
        page = ct.list_tags(**kwargs)
        for entry in page["ResourceTagList"]:
            assert entry["ResourceId"] not in found, f"{entry['ResourceId']!r} was listed twice"
            found[entry["ResourceId"]] = entry["TagsList"]
        token = page.get("NextToken")
        if not token:
            return found


def _as_pairs(tag_list: list) -> set:
    for tag in tag_list:
        assert set(tag) == {"Key", "Value"}, f"a listed tag carries fields {sorted(tag)!r}"
    return {(t["Key"], t["Value"]) for t in tag_list}


def _settled(ct, arns: list, want: dict) -> dict:
    """Poll ListTags until every trail lists the wanted pairs; raise quoting the last answer."""
    deadline = time.monotonic() + 60
    while True:
        listed = _tag_lists(ct, arns)
        if set(listed) == set(want) and all(_as_pairs(listed[a]) == want[a] for a in want):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTags never converged on the expected tags; last {listed!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTags over two trail ARNs returns one entry per trail, each holding exactly that trail's
    Key/Value tags, and a RemoveTags on one trail leaves the other's tags untouched.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-additional-cli-commands.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    names = [ctx.unique_name("sim2real-cttag-a-"), ctx.unique_name("sim2real-cttag-b-")]
    arns = [f"arn:aws:cloudtrail:{ctx.region}:{ctx.account}:trail/{n}" for n in names]
    bucket = _shared_bucket(ctx, s3, arns)

    first_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": "ledger"}]
    got_a = _new_trail(ct, names[0], bucket, first_tags)
    ctx.on_cleanup(_teardown(lambda n=names[0]: ct.delete_trail(Name=n), "TrailNotFoundException"))
    second_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "beta"}]
    got_b = _new_trail(ct, names[1], bucket, second_tags)
    ctx.on_cleanup(_teardown(lambda n=names[1]: ct.delete_trail(Name=n), "TrailNotFoundException"))
    assert [got_a, got_b] == arns, f"CreateTrail returned ARNs of an unexpected form: {[got_a, got_b]!r}"

    ct.add_tags(ResourceId=arns[1], TagsList=[{"Key": "owner", "Value": "data platform"}])

    want_a = {("sim2real", CHECK), ("team", "ledger")}
    want_b = {("sim2real", CHECK), ("stage", "beta"), ("owner", "data platform")}
    listed = _settled(ct, arns, {arns[0]: want_a, arns[1]: want_b})
    assert set(listed) == set(arns), f"ListTags answered for {len(listed)} resources, not the two trails"
    assert _as_pairs(listed[arns[1]]) == want_b, f"second trail lists {listed[arns[1]]!r}"

    ct.remove_tags(ResourceId=arns[1], TagsList=[{"Key": "stage"}])
    after = _settled(ct, arns, {arns[0]: want_a, arns[1]: want_b - {("stage", "beta")}})
    assert _as_pairs(after[arns[0]]) == want_a, (
        f"removing a tag from the second trail changed the first to {after[arns[0]]!r}"
    )
    assert ("stage", "beta") not in _as_pairs(after[arns[1]]), (
        f"the removed tag is still listed on the second trail: {after[arns[1]]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
