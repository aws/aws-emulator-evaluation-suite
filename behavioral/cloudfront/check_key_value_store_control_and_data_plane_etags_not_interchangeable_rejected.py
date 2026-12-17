"""key-value-store-control-and-data-plane-etags-not-interchangeable-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-control-and-data-plane-etags-not-interchangeable-rejected"
GROUP = "concurrency-token"
SERVICES = ["cloudfront"]

_KEY = "palette"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _store_ready(cf, name: str, budget_s: float = 240.0) -> dict:
    """DescribeKeyValueStore once the store reports READY."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = cf.describe_key_value_store(Name=name)
        if seen["KeyValueStore"]["Status"] == "READY":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"store stayed {seen['KeyValueStore']['Status']!r} for {budget_s}s, never READY"
            )
        time.sleep(2.0)


def _drop_store(cf, name: str) -> None:
    cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The CloudFront and KeyValueStore DescribeKeyValueStore calls return different ETags: each
    write refuses the other API's ETag and changes nothing, and accepts its own.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/kvs-with-functions-kvp.html
    """
    cf = ctx.client("cloudfront")
    kvs = ctx.client("cloudfront-keyvaluestore")
    store = ctx.unique_name("sim2real-kvsetag-")

    cf.create_key_value_store(
        Name=store, Comment="before",
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_store(cf, store), "EntityNotFound"))

    control = _store_ready(cf, store)
    arn = control["KeyValueStore"]["ARN"]
    data = kvs.describe_key_value_store(KvsARN=arn)
    assert data["KvsARN"] == arn, f"the data plane describes {data['KvsARN']!r}, not the store's ARN"
    assert data["ETag"] != control["ETag"], (
        f"both DescribeKeyValueStore calls returned the same ETag {data['ETag']!r}"
    )

    # The control plane's ETag handed to a data-plane write.
    code, message = _refusal(
        lambda: kvs.put_key(KvsARN=arn, Key=_KEY, Value="teal", IfMatch=control["ETag"])
    )
    assert (code, message) == ("ValidationException", "Pre-Condition failed during update of Key-Value-Store"), (
        f"PutKey with the CloudFront API's ETag answered {(code, message)!r}"
    )
    data_after = kvs.describe_key_value_store(KvsARN=arn)
    assert data_after["ItemCount"] == 0, (
        f"the refused PutKey left ItemCount {data_after['ItemCount']!r}, expected 0"
    )
    assert data_after["ETag"] == data["ETag"], "the refused PutKey moved the data-plane ETag"

    # The data plane's ETag handed to a control-plane write.
    code, message = _refusal(
        lambda: cf.update_key_value_store(Name=store, IfMatch=data["ETag"], Comment="after")
    )
    assert (code, message) == (
        "InvalidIfMatchVersion", "The If-Match version is missing or not valid for the resource.",
    ), f"UpdateKeyValueStore with the KeyValueStore API's ETag answered {(code, message)!r}"
    control_after = cf.describe_key_value_store(Name=store)
    assert control_after["KeyValueStore"]["Comment"] == "before", (
        f"the refused update changed Comment to {control_after['KeyValueStore']['Comment']!r}"
    )

    # Each API accepts its own ETag for the same writes.
    put = kvs.put_key(KvsARN=arn, Key=_KEY, Value="teal", IfMatch=data_after["ETag"])
    assert put["ItemCount"] == 1, f"PutKey with its own API's ETag reports ItemCount {put['ItemCount']!r}"
    got = kvs.get_key(KvsARN=arn, Key=_KEY)
    assert got["Value"] == "teal", f"GetKey reads {got['Value']!r} after the accepted PutKey"

    cf.update_key_value_store(Name=store, IfMatch=control_after["ETag"], Comment="after")
    final = _store_ready(cf, store)
    assert final["KeyValueStore"]["Comment"] == "after", (
        f"UpdateKeyValueStore with its own API's ETag left Comment {final['KeyValueStore']['Comment']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
