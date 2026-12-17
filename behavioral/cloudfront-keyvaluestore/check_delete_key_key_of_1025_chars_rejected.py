"""delete-key-key-of-1025-chars-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-key-of-1025-chars-rejected"
GROUP = "key-length"
SERVICES = ["cloudfront-keyvaluestore"]

KEY_LABEL_MAX = 1024


def _denied(call):
    """The (code, message) pair of the call's error; returning normally fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    resp.pop("ResponseMetadata", None)
    raise AssertionError(f"the call should have been refused, it answered {resp!r}")


def _new_store(ctx):
    """A READY key value store owned by this run, removed in cleanup."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvs-dklen-")
    made = cf.create_key_value_store(Name=name, Comment="sim2real DeleteKey key bound",
                                     Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})["KeyValueStore"]
    arn = made["ARN"]
    assert re.fullmatch(rf"arn:aws(-[a-z]+)*:cloudfront::{ctx.account}:key-value-store/[0-9a-fA-F-]{{36}}", arn), (
        f"CreateKeyValueStore answered ARN {arn!r}"
    )
    assert arn.endswith("/" + made["Id"]), f"the ARN {arn!r} does not end in the store Id {made['Id']!r}"

    def _discard() -> None:
        try:
            tag = cf.describe_key_value_store(Name=name)["ETag"]
            cf.delete_key_value_store(Name=name, IfMatch=tag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound":
                raise

    ctx.on_cleanup(_discard)
    remaining = ctx.time_left()
    remaining = 300.0 if remaining is None else remaining
    stop = time.monotonic() + max(10.0, min(180.0, remaining - 60.0))
    while True:
        status = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if status == "READY":
            return arn
        assert time.monotonic() < stop, f"store status {status!r} never reached READY"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteKey accepts a Key of 1024 characters and refuses 1025 with the length validation, leaving
    the store unchanged; the same If-Match then deletes a real key.
    """
    arn = _new_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")
    put = kvs.put_key(KvsARN=arn, Key="resident", Value="stays",
                      IfMatch=kvs.describe_key_value_store(KvsARN=arn)["ETag"])
    assert put["ItemCount"] == 1, f"one PutKey gave ItemCount {put['ItemCount']!r}"

    longest = "x" * KEY_LABEL_MAX
    edge = kvs.delete_key(KvsARN=arn, Key=longest, IfMatch=put["ETag"])
    assert (edge["ItemCount"], edge["TotalSizeInBytes"]) == (1, put["TotalSizeInBytes"]), (
        f"deleting an unwritten {KEY_LABEL_MAX}-character key changed the store: {edge['ItemCount']!r} items, "
        f"{edge['TotalSizeInBytes']!r} bytes"
    )

    etag = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    too_long = "x" * (KEY_LABEL_MAX + 1)
    got = _denied(lambda: kvs.delete_key(KvsARN=arn, Key=too_long, IfMatch=etag))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'key' failed to satisfy constraint: "
        f"Member must have length less than or equal to {KEY_LABEL_MAX}",
    )
    assert got == want, f"a {KEY_LABEL_MAX + 1}-character Key answered {got[0]!r}: {got[1]!r:.300}"

    unchanged = kvs.describe_key_value_store(KvsARN=arn)
    assert (unchanged["ETag"], unchanged["ItemCount"]) == (etag, 1), (
        f"the refused DeleteKey changed the store: ItemCount {unchanged['ItemCount']!r}, "
        f"ETag moved {unchanged['ETag'] != etag!r}"
    )

    removed = kvs.delete_key(KvsARN=arn, Key="resident", IfMatch=etag)
    assert removed["ItemCount"] == 0, f"deleting the only key left ItemCount {removed['ItemCount']!r}"
    miss = _denied(lambda: kvs.get_key(KvsARN=arn, Key="resident"))
    assert miss == ("ResourceNotFoundException", "No such Key exists"), (
        f"the deleted key still answered {miss!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
