"""delete-key-reports-remaining-count-and-size."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-reports-remaining-count-and-size"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]


def _signer_available() -> None:
    """The key value store API signs with SigV4A, which botocore can do only through awscrt."""
    from botocore.compat import HAS_CRT

    if HAS_CRT:
        return
    from fidelity_tests_runner import RequiredToolMissing

    raise RequiredToolMissing(["awscrt"])


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_store(cf, name: str) -> None:
    etag = cf.describe_key_value_store(Name=name)["ETag"]
    cf.delete_key_value_store(Name=name, IfMatch=etag)


def _ready_store(ctx) -> str:
    """Create a store of this check's own, wait until it serves keys, and return its ARN."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvs-delcount-")
    made = cf.create_key_value_store(
        Name=name,
        Comment="sim2real delete counters",
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    ctx.on_cleanup(_teardown(lambda n=name: _drop_store(cf, n), "EntityNotFound"))
    arn = made["KeyValueStore"]["ARN"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudfront::{ctx.account}:key-value-store/[0-9a-f-]+", arn), (
        f"CreateKeyValueStore returned an ARN of unexpected shape: {arn!r}"
    )
    deadline = time.monotonic() + 240.0
    status = None
    while time.monotonic() < deadline:
        status = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if status == "READY":
            return arn
        time.sleep(2.0)
    raise AssertionError(f"the store did not reach READY within 240 s; last status {status!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteKey answers with the ItemCount and TotalSizeInBytes left after the delete: removing a key
    returns the store to the exact size it had before that key was written, as Describe and ListKeys agree."""
    _signer_available()
    arn = _ready_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    empty = kvs.describe_key_value_store(KvsARN=arn)
    kvs.update_keys(
        KvsARN=arn, IfMatch=empty["ETag"],
        Puts=[
            {"Key": "keep-one", "Value": "a" * 10},
            {"Key": "keep-two", "Value": "c" * 30},
            {"Key": "later-gone", "Value": "d" * 40},
        ],
    )
    three = kvs.describe_key_value_store(KvsARN=arn)
    assert three["ItemCount"] == 3, f"after seeding three keys Describe reports ItemCount {three['ItemCount']!r}"
    size_three = three["TotalSizeInBytes"]
    assert size_three > 0, f"three non-empty keys report TotalSizeInBytes {size_three!r}"

    grown = kvs.put_key(KvsARN=arn, Key="transient", Value="b" * 200, IfMatch=three["ETag"])
    assert grown["ItemCount"] == 4, f"PutKey of a fourth key reported ItemCount {grown['ItemCount']!r}"
    assert grown["TotalSizeInBytes"] > size_three, (
        f"a 200-character value left TotalSizeInBytes at {grown['TotalSizeInBytes']!r} (was {size_three!r})"
    )

    shrunk = kvs.delete_key(KvsARN=arn, Key="transient", IfMatch=grown["ETag"])
    assert shrunk["ItemCount"] == 3, f"DeleteKey reported ItemCount {shrunk['ItemCount']!r}, expected 3 left"
    assert shrunk["TotalSizeInBytes"] == size_three, (
        f"DeleteKey reported TotalSizeInBytes {shrunk['TotalSizeInBytes']!r}, expected the pre-write {size_three!r}"
    )
    read_back = kvs.describe_key_value_store(KvsARN=arn)
    assert (read_back["ItemCount"], read_back["TotalSizeInBytes"]) == (3, size_three), (
        f"Describe after the delete reports {read_back['ItemCount']!r} items, "
        f"{read_back['TotalSizeInBytes']!r} bytes; expected 3 and {size_three!r}"
    )

    second = kvs.delete_key(KvsARN=arn, Key="later-gone", IfMatch=shrunk["ETag"])
    assert second["ItemCount"] == 2, f"the second DeleteKey reported ItemCount {second['ItemCount']!r}, expected 2"
    assert 0 < second["TotalSizeInBytes"] < size_three, (
        f"the second DeleteKey reported TotalSizeInBytes {second['TotalSizeInBytes']!r}, "
        f"expected between 0 and {size_three!r}"
    )
    final = kvs.describe_key_value_store(KvsARN=arn)
    assert final["TotalSizeInBytes"] == second["TotalSizeInBytes"], (
        f"Describe reports {final['TotalSizeInBytes']!r} bytes, the delete reported {second['TotalSizeInBytes']!r}"
    )
    left = sorted(i["Key"] for i in kvs.list_keys(KvsARN=arn, MaxResults=50)["Items"])
    assert left == ["keep-one", "keep-two"], f"ListKeys after both deletes holds {left!r}"
    assert len(left) == second["ItemCount"], f"ListKeys holds {len(left)} keys, DeleteKey said {second['ItemCount']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
