"""update-keys-delete-key-of-1025-chars-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-keys-delete-key-of-1025-chars-rejected"
GROUP = "key-length"
SERVICES = ["cloudfront-keyvaluestore"]

MAX_DELETE_KEY_LEN = 1024


def _rejection(call):
    """Code and message of the error the call raises; a success raises AssertionError."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


def _ready_store(ctx):
    """Create a store, register its deletion, and wait until the data plane can use it."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvs-dellen-")
    made = cf.create_key_value_store(Name=name, Comment="sim2real batch delete key bound",
                                     Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})["KeyValueStore"]
    arn = made["ARN"]
    assert re.fullmatch(rf"arn:aws(-[a-z]+)*:cloudfront::{ctx.account}:key-value-store/[0-9a-fA-F-]{{36}}", arn), (
        f"CreateKeyValueStore answered ARN {arn!r}"
    )
    assert arn.endswith("/" + made["Id"]), f"the ARN {arn!r} does not end in the store Id {made['Id']!r}"

    def _drop() -> None:
        try:
            cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound":
                raise

    ctx.on_cleanup(_drop)
    budget = ctx.time_left() or 300.0
    until = time.monotonic() + max(10.0, min(180.0, budget - 60.0))
    while True:
        state = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if state == "READY":
            return arn
        assert time.monotonic() < until, f"store did not become READY, last status {state!r}"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An UpdateKeys Deletes entry of 1024 characters is accepted beside a real delete, while one of
    1025 characters fails the length validation and the whole batch, its valid delete included, is void.
    """
    arn = _ready_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")
    seeded = kvs.update_keys(
        KvsARN=arn, IfMatch=kvs.describe_key_value_store(KvsARN=arn)["ETag"],
        Puts=[{"Key": "first", "Value": "one"}, {"Key": "second", "Value": "two"}])
    assert seeded["ItemCount"] == 2, f"seeding two keys gave ItemCount {seeded['ItemCount']!r}"

    at_max = "z" * MAX_DELETE_KEY_LEN
    done = kvs.update_keys(KvsARN=arn, IfMatch=seeded["ETag"],
                           Deletes=[{"Key": at_max}, {"Key": "first"}])
    assert done["ItemCount"] == 1, f"the batch with a {MAX_DELETE_KEY_LEN}-character delete left ItemCount {done['ItemCount']!r}"
    gone = _rejection(lambda: kvs.get_key(KvsARN=arn, Key="first"))
    assert gone == ("ResourceNotFoundException", "No such Key exists"), (
        f"the key deleted beside the {MAX_DELETE_KEY_LEN}-character entry still answered {gone!r}"
    )

    etag = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    over = "z" * (MAX_DELETE_KEY_LEN + 1)
    got = _rejection(lambda: kvs.update_keys(KvsARN=arn, IfMatch=etag,
                                             Deletes=[{"Key": "second"}, {"Key": over}]))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{over}' at 'deletes.2.member.key' failed to satisfy "
        f"constraint: Member must have length less than or equal to {MAX_DELETE_KEY_LEN}",
    )
    assert got == want, f"a {MAX_DELETE_KEY_LEN + 1}-character delete answered {got[0]!r}: {got[1]!r:.300}"

    kept = kvs.get_key(KvsARN=arn, Key="second")
    assert (kept["Value"], kept["ItemCount"]) == ("two", 1), (
        f"the refused batch touched its valid delete: value {kept['Value']!r}, ItemCount {kept['ItemCount']!r}"
    )
    now = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    assert now == etag, "the refused batch moved the store's ETag"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
