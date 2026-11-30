"""lifecycle-rule-with-neither-prefix-nor-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-rule-with-neither-prefix-nor-filter"
GROUP = "lifecycle"
SERVICES = ["s3"]

_MALFORMED = (
    "The XML you provided was not well-formed or did not validate against our published schema"
)


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refusal(fn):
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version, then the bucket; only NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rules_once_settled(ctx, s3, bucket: str, want_ids: list) -> list:
    """The bucket's lifecycle rules, polled until their IDs are ``want_ids``."""
    deadline = time.monotonic() + max(10.0, min(90.0, _time_left(ctx) - 60))
    last = None
    while True:
        try:
            rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
            last = [r["ID"] for r in rules]
            if last == want_ids:
                return rules
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
            last = "NoSuchLifecycleConfiguration"
        if time.monotonic() > deadline:
            raise AssertionError(f"lifecycle rule IDs never became {want_ids!r}; last read {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle rule carrying neither a Filter nor a Prefix is refused as MalformedXML and the
    stored configuration is untouched; the same rule with an empty Prefix is accepted.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcnone-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    control = {"ID": "keep-staging", "Filter": {"Prefix": "staging/"}, "Status": "Enabled",
               "Expiration": {"Days": 45}}
    s3.put_bucket_lifecycle_configuration(Bucket=bucket,
                                          LifecycleConfiguration={"Rules": [control]})
    stored = _rules_once_settled(ctx, s3, bucket, ["keep-staging"])
    assert stored[0].get("Filter") == {"Prefix": "staging/"}, (
        f"the control rule's filter read back as {stored[0].get('Filter')!r}"
    )

    bare = {"ID": "unscoped", "Status": "Enabled", "Expiration": {"Days": 30}}
    got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [bare]}))
    assert got == ("MalformedXML", _MALFORMED), (
        f"a rule with neither Filter nor Prefix answered {got!r}"
    )

    after = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [(r["ID"], r.get("Filter"), r["Expiration"].get("Days")) for r in after] == [
        ("keep-staging", {"Prefix": "staging/"}, 45)
    ], f"the refused put changed the stored rules to {after!r}"

    scoped = dict(bare, Prefix="")
    s3.put_bucket_lifecycle_configuration(Bucket=bucket,
                                          LifecycleConfiguration={"Rules": [scoped]})
    replaced = _rules_once_settled(ctx, s3, bucket, ["unscoped"])
    assert replaced[0].get("Prefix") == "" and "Filter" not in replaced[0], (
        f"the rule with an empty Prefix read back as {replaced[0]!r}"
    )
    assert replaced[0]["Expiration"].get("Days") == 30, (
        f"the accepted rule's expiration read back as {replaced[0]['Expiration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
