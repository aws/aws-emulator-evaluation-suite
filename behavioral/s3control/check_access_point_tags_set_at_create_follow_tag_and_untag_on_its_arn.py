"""access-point-tags-set-at-create-follow-tag-and-untag-on-its-arn."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-point-tags-set-at-create-follow-tag-and-untag-on-its-arn"
GROUP = "tagging"
SERVICES = ["s3control"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Tags given to CreateAccessPoint list on the access point's ARN; TagResource upserts, UntagResource
    removes only the named key, and once the access point is deleted its ARN neither lists nor takes
    tags.
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    account = ctx.account
    bucket = ctx.unique_name("sim2real-aptag-").lower()
    name = ctx.unique_name("sim2real-aptag-").lower()

    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3c.create_access_point(
        AccountId=account, Name=name, Bucket=bucket,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": "blue"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: s3c.delete_access_point(AccountId=account, Name=name), "NoSuchAccessPoint"))

    arn = s3c.get_access_point(AccountId=account, Name=name)["AccessPointArn"]
    # The partition is read from the caller's own ARN rather than assumed.
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    expected_arn = f"arn:{partition}:s3:{ctx.region}:{account}:accesspoint/{name}"
    assert arn == expected_arn, (
        f"GetAccessPoint reported an ARN of shape {arn.replace(account, '<account>')!r}, expected "
        f"{expected_arn.replace(account, '<account>')!r}"
    )

    def listed():
        got = s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn)["Tags"]
        return {t["Key"]: t["Value"] for t in got}

    at_create = _until(ctx, listed, {"sim2real": CHECK, "team": "blue"})
    assert at_create == {"sim2real": CHECK, "team": "blue"}, (
        f"the access point's ARN listed tags {at_create!r}; CreateAccessPoint set sim2real and "
        "team=blue"
    )

    s3c.tag_resource(AccountId=account, ResourceArn=arn, Tags=[
        {"Key": "team", "Value": "green"}, {"Key": "stage", "Value": "one"}])
    upserted = _until(ctx, listed, {"sim2real": CHECK, "team": "green", "stage": "one"})
    assert upserted == {"sim2real": CHECK, "team": "green", "stage": "one"}, (
        f"after TagResource overwrote team and added stage the ARN listed {upserted!r}"
    )

    s3c.untag_resource(AccountId=account, ResourceArn=arn, TagKeys=["team"])
    trimmed = _until(ctx, listed, {"sim2real": CHECK, "stage": "one"})
    assert trimmed == {"sim2real": CHECK, "stage": "one"}, (
        f"after UntagResource removed team the ARN listed {trimmed!r}"
    )

    still = s3c.get_access_point(AccountId=account, Name=name)
    assert still.get("Bucket") == bucket and still.get("AccessPointArn") == arn, (
        f"tagging changed the access point: it now reads bucket {still.get('Bucket')!r}"
    )

    s3c.delete_access_point(AccountId=account, Name=name)
    code, message = _error(lambda: s3c.get_access_point(AccountId=account, Name=name))
    assert (code, message) == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"GetAccessPoint after the delete answered {(code, message)!r}"
    )
    after = _error(lambda: s3c.list_tags_for_resource(AccountId=account, ResourceArn=arn))
    assert after == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"ListTagsForResource on the deleted access point's ARN answered {after!r}"
    )
    retag = _error(lambda: s3c.tag_resource(
        AccountId=account, ResourceArn=arn, Tags=[{"Key": "stage", "Value": "two"}]))
    assert retag == ("NoSuchAccessPoint", "The specified accesspoint does not exist"), (
        f"TagResource on the deleted access point's ARN answered {retag!r}"
    )


# ===== helpers =====

def _until(ctx, read, want):
    """``read()`` polled until it equals ``want`` or a bounded deadline passes; the last read."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(30.0, left - 60.0))
    while True:
        got = read()
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(1)


def _error(fn):
    """The (code, message) ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
