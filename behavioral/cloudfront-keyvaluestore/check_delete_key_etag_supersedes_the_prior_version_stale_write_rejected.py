"""delete-key-etag-supersedes-the-prior-version-stale-write-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-etag-supersedes-the-prior-version-stale-write-rejected"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]



def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises itself if the call succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _drop_store(cf, name):
    """Delete the store by name; only EntityNotFound means it is already gone."""
    try:
        etag = cf.describe_key_value_store(Name=name)["ETag"]
        cf.delete_key_value_store(Name=name, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _new_store(ctx):
    """Create a store of the check's own and poll until it reports READY; returns its ARN."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvs-de-")
    store = cf.create_key_value_store(Name=name, Comment="sim2real delete version handoff")["KeyValueStore"]
    ctx.on_cleanup(lambda n=name: _drop_store(cf, n))
    arn = store["ARN"]
    assert re.fullmatch(
        rf"arn:aws(-[a-z]+)*:cloudfront::{re.escape(ctx.account)}:key-value-store/[0-9a-fA-F-]{{36}}",
        arn), f"CreateKeyValueStore returned a {len(arn)}-character ARN outside the key-value-store form"
    left = ctx.time_left()
    left = 300.0 if left is None else left
    until = time.monotonic() + max(30.0, min(240.0, left - 60.0))
    seen = None
    while time.monotonic() < until:
        seen = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if seen.upper() == "READY":
            return arn
        time.sleep(2)
    raise AssertionError(f"store {name!r} did not become READY; last status {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The ETag DeleteKey returns is the store's new version: a PutKey still carrying the pre-delete
    version is refused with ValidationException and writes nothing, and the same PutKey carrying
    the ETag from DeleteKey succeeds.
    """
    arn = _new_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    start = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    seeded = kvs.update_keys(KvsARN=arn, IfMatch=start,
                             Puts=[{"Key": "left", "Value": "L"}, {"Key": "right", "Value": "R"}])
    before_delete = seeded["ETag"]
    assert isinstance(before_delete, str) and before_delete, (
        f"UpdateKeys returned version {before_delete!r}, not a non-empty string"
    )

    deleted = kvs.delete_key(KvsARN=arn, Key="left", IfMatch=before_delete)
    assert isinstance(deleted["ETag"], str) and deleted["ETag"], (
        f"DeleteKey returned version {deleted['ETag']!r}, not a non-empty string"
    )
    assert deleted["ItemCount"] == 1, f"DeleteKey of one of two keys reported {deleted['ItemCount']!r}"
    assert deleted["ETag"] != before_delete, (
        f"DeleteKey returned the version it was given, {before_delete!r}"
    )
    described = kvs.describe_key_value_store(KvsARN=arn)
    assert described["ETag"] == deleted["ETag"], (
        f"DescribeKeyValueStore reports {described['ETag']!r}, DeleteKey returned {deleted['ETag']!r}"
    )

    stale = _refusal(lambda: kvs.put_key(KvsARN=arn, Key="late", Value="v", IfMatch=before_delete))
    assert stale == ("ValidationException", "Pre-Condition failed during update of Key-Value-Store"), (
        f"PutKey with the pre-delete version answered {stale!r}"
    )
    missing = _refusal(lambda: kvs.get_key(KvsARN=arn, Key="late"))
    assert missing == ("ResourceNotFoundException", "No such Key exists"), (
        f"GetKey of the refused key answered {missing!r}"
    )
    unchanged = kvs.describe_key_value_store(KvsARN=arn)
    assert (unchanged["ETag"], unchanged["ItemCount"]) == (deleted["ETag"], 1), (
        f"after the refused PutKey the store is at {unchanged['ETag']!r} with "
        f"{unchanged['ItemCount']!r} items"
    )

    written = kvs.put_key(KvsARN=arn, Key="late", Value="v", IfMatch=deleted["ETag"])
    assert written["ItemCount"] == 2, f"PutKey with DeleteKey's version reported {written['ItemCount']!r}"
    value = kvs.get_key(KvsARN=arn, Key="late")["Value"]
    assert value == "v", f"the key written with DeleteKey's version reads {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
