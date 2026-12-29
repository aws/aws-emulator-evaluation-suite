"""create-key-value-store-location-and-etag-address-the-new-store."""
from __future__ import annotations

import re
import time
from urllib.parse import unquote, urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-value-store-location-and-etag-address-the-new-store"
GROUP = "key-value-store"
SERVICES = ["cloudfront"]
_STALE_MESSAGE = (
    "The request failed because it didn't meet the preconditions in one or more request-header fields."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_ready(cf, name: str, ctx) -> dict:
    """DescribeKeyValueStore until the store is READY; returns that response."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(5.0, min(240.0, left - 60.0)))
    while True:
        seen = cf.describe_key_value_store(Name=name)
        if seen["KeyValueStore"]["Status"] == "READY":
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"store stayed {seen['KeyValueStore']['Status']!r} past the deadline")
        time.sleep(2)


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(result)!r}")


def _delete(cf, name: str) -> None:
    cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateKeyValueStore answers an ETag and a Location beside the store: the Location's path ends
    with the store's ARN, which the key value data plane accepts; once READY the store has a new
    ETag, and Update refuses Create's ETag and each superseded one PreconditionFailed.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateKeyValueStore.html
    """
    cf = ctx.client("cloudfront")
    kvs = ctx.client("cloudfront-keyvaluestore")
    name = ctx.unique_name("sim2real-kvsloc-")[:64]

    made = cf.create_key_value_store(Name=name, Comment="location read")
    ctx.on_cleanup(_teardown(lambda: _delete(cf, name), "EntityNotFound"))
    store = made["KeyValueStore"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/[0-9a-f-]{{36}}", store["ARN"]
    ), "CreateKeyValueStore answered an ARN not of the form arn:<partition>:cloudfront::<account>:key-value-store/<uuid>"

    etag = made.get("ETag") or ""
    assert re.fullmatch(r"E[0-9A-Z]{10,15}", etag), "CreateKeyValueStore's ETag is not an E-prefixed version token"
    location = made.get("Location") or ""
    path = unquote(urlparse(location).path)
    prefix = "/2020-05-31/key-value-store/"
    assert path.startswith(prefix), f"the Location path does not start with {prefix!r}"
    located = path[len(prefix):]
    assert located == store["ARN"], (
        "the Location path does not end with the ARN the create returned for the store"
    )

    ready = _until_ready(cf, name, ctx)
    # The key value data plane addresses the store by the ARN the Location carries.
    seen = kvs.describe_key_value_store(KvsARN=located)
    assert (seen["KvsARN"], seen["ItemCount"]) == (store["ARN"], 0), (
        f"the data plane read through the Location's ARN answered {seen['ItemCount']!r} items "
        f"for the same store: {seen['KvsARN'] == store['ARN']!r}"
    )

    assert store["Status"] == "PROVISIONING", f"CreateKeyValueStore answered Status {store['Status']!r}"
    # The store's version moves on when it leaves PROVISIONING, so Create's ETag no longer matches.
    assert re.fullmatch(r"E[0-9A-Z]{10,15}", ready["ETag"]) and ready["ETag"] != etag, (
        "the READY store's ETag is not a fresh E-prefixed version token"
    )
    superseded = _refusal(lambda: cf.update_key_value_store(Name=name, Comment="stale", IfMatch=etag))
    assert superseded == ("PreconditionFailed", _STALE_MESSAGE), (
        f"an update with Create's ETag on the READY store answered {superseded!r}"
    )
    updated = cf.update_key_value_store(Name=name, Comment="addressed by location",
                                        IfMatch=ready["ETag"])
    assert updated["ETag"] != ready["ETag"], "UpdateKeyValueStore left the store's ETag unchanged"
    stale = _refusal(lambda: cf.update_key_value_store(Name=name, Comment="stale",
                                                       IfMatch=ready["ETag"]))
    assert stale == ("PreconditionFailed", _STALE_MESSAGE), (
        f"an update with the ETag the first update superseded answered {stale!r}"
    )
    after = cf.describe_key_value_store(Name=name)
    assert after["KeyValueStore"]["Comment"] == "addressed by location", (
        f"after the update the store's Comment reads {after['KeyValueStore']['Comment']!r}"
    )
    assert after["ETag"] == updated["ETag"], "DescribeKeyValueStore's ETag differs from Update's"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
