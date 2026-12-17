"""delete-key-over-quota-key-is-a-no-op-unlike-put-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-over-quota-key-is-a-no-op-unlike-put-key"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]

_KEY_LIMIT_BYTES = 512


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
    name = ctx.unique_name("sim2real-kvs-dq-")
    store = cf.create_key_value_store(Name=name, Comment="sim2real key size quota on delete")["KeyValueStore"]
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """The 512-byte key quota binds writes only: PutKey of a 513-byte key is refused with
    ServiceQuotaExceededException, while DeleteKey of that absent key succeeds as a no-op that
    leaves every stored pair in place and reports the store's current version.
    """
    arn = _new_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    at_limit = "q" * _KEY_LIMIT_BYTES
    over_limit = "q" * (_KEY_LIMIT_BYTES + 1)
    start = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    seeded = kvs.put_key(KvsARN=arn, Key=at_limit, Value="held", IfMatch=start)
    assert seeded["ItemCount"] == 1, f"seeding one key gave ItemCount {seeded['ItemCount']!r}"

    put_refused = _refusal(lambda: kvs.put_key(KvsARN=arn, Key=over_limit, Value="x",
                                               IfMatch=seeded["ETag"]))
    assert put_refused == ("ServiceQuotaExceededException",
                           "Limit exceeded: Maximum size of a key in a key value pair"), (
        f"PutKey of a {len(over_limit)}-byte key answered {put_refused!r}"
    )

    current = kvs.describe_key_value_store(KvsARN=arn)
    assert current["ETag"] == seeded["ETag"], (
        f"a refused PutKey moved the store version from {seeded['ETag']!r} to {current['ETag']!r}"
    )
    deleted = kvs.delete_key(KvsARN=arn, Key=over_limit, IfMatch=current["ETag"])
    assert deleted["ItemCount"] == 1, (
        f"DeleteKey of an absent {len(over_limit)}-byte key reported ItemCount {deleted['ItemCount']!r}"
    )
    assert deleted["TotalSizeInBytes"] == seeded["TotalSizeInBytes"], (
        f"DeleteKey of an absent key moved TotalSizeInBytes from {seeded['TotalSizeInBytes']!r} "
        f"to {deleted['TotalSizeInBytes']!r}"
    )
    assert deleted["ETag"] == current["ETag"], (
        f"DeleteKey of an absent key reported version {deleted['ETag']!r}, the store was at "
        f"{current['ETag']!r}"
    )

    after = kvs.describe_key_value_store(KvsARN=arn)
    assert after["ETag"] == seeded["ETag"], (
        f"DescribeKeyValueStore reports version {after['ETag']!r} after the no-op delete, the seeded "
        f"version was {seeded['ETag']!r}"
    )
    assert after["ItemCount"] == 1, f"the store holds {after['ItemCount']!r} items after the no-op delete"
    held = kvs.get_key(KvsARN=arn, Key=at_limit)["Value"]
    assert held == "held", f"the key at the quota reads {held!r} after the no-op delete"
    absent = _refusal(lambda: kvs.get_key(KvsARN=arn, Key=over_limit))
    assert absent == ("ResourceNotFoundException", "No such Key exists"), (
        f"GetKey of the {len(over_limit)}-byte key answered {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
