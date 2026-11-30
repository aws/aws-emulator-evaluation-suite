"""lifecycle-and-filter-with-two-prefixes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-and-filter-with-two-prefixes-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_ONE_PREFIX = "An And operator may only contain one 'Prefix'."
_FIRST = "<Prefix>reports/</Prefix>"
_SECOND = "<Prefix>archive/</Prefix>"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the configuration to be refused, but it succeeded: {result!r}")


def _rules(prefix: str) -> dict:
    return {"Rules": [{
        "ID": "scoped-expiry",
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": prefix, "Tags": [{"Key": "tier", "Value": "cold"}]}},
        "Expiration": {"Days": 30},
    }]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A lifecycle And filter holds at most one Prefix: a document with two is refused InvalidRequest
    and the rule stored by the accepted one-prefix document stays in force.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcand-")
    make = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        make["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**make)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))

    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration=_rules("reports/"))
    ctx.on_cleanup(_teardown(
        lambda b=bucket: s3.delete_bucket_lifecycle(Bucket=b), "NoSuchBucket"
    ))
    before = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [r["Filter"] for r in before] == [_rules("reports/")["Rules"][0]["Filter"]], (
        f"the one-prefix And filter was stored as {[r['Filter'] for r in before]!r}"
    )

    added = {"done": False}

    def _second_prefix(params, **_):
        """Insert a second Prefix beside the first inside And, once; checksums follow the edit."""
        body = params["body"].decode() if isinstance(params["body"], bytes) else params["body"]
        assert body.count(_FIRST) == 1, f"the serialized document holds {body.count(_FIRST)} prefixes"
        params["body"] = body.replace(_FIRST, _FIRST + _SECOND).encode()
        for name in list(params["headers"]):
            if name.lower() == "content-md5" or name.lower().startswith("x-amz-checksum-"):
                del params["headers"][name]
        added["done"] = True

    event = "before-call.s3.PutBucketLifecycleConfiguration"
    s3.meta.events.register(event, _second_prefix, unique_id="second-prefix")
    try:
        got = _refusal(lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration=_rules("reports/")
        ))
    finally:
        s3.meta.events.unregister(event, unique_id="second-prefix")
    assert added["done"], "the second Prefix was never inserted into the request"
    assert got == ("InvalidRequest", _ONE_PREFIX), (
        f"an And filter with two Prefix elements answered {got!r}, "
        f"expected ('InvalidRequest', {_ONE_PREFIX!r})"
    )

    after = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert after == before, (
        f"the refused document changed the stored rules from {before!r} to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
