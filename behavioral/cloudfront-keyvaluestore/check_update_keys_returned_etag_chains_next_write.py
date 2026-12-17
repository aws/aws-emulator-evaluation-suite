"""update-keys-returned-etag-chains-next-write."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-keys-returned-etag-chains-next-write"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]

ETAG_SHAPE = re.compile(r"KV[0-9A-Z]{10,16}")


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
    name = ctx.unique_name("sim2real-kvs-chain-")
    made = cf.create_key_value_store(
        Name=name,
        Comment="sim2real returned version chaining",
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


def _matches_describe(kvs, arn: str, answer: dict, used: list, step: str, count: int) -> None:
    """The write's answer is the store's state now: a new version, equal to what Describe reports."""
    etag = answer["ETag"]
    assert isinstance(etag, str) and ETAG_SHAPE.fullmatch(etag), (
        f"{step} returned an ETag of unexpected shape: {etag!r}"
    )
    assert etag not in used, f"{step} returned an ETag already seen earlier in the chain: {etag!r}"
    assert answer["ItemCount"] == count, f"{step} reported ItemCount {answer['ItemCount']!r}, expected {count}"
    now = kvs.describe_key_value_store(KvsARN=arn)
    assert now["ETag"] == etag, f"after {step} Describe reports ETag {now['ETag']!r}, the write returned {etag!r}"
    assert now["ItemCount"] == count, f"after {step} Describe reports ItemCount {now['ItemCount']!r}, expected {count}"
    assert now["TotalSizeInBytes"] == answer["TotalSizeInBytes"], (
        f"after {step} Describe reports TotalSizeInBytes {now['TotalSizeInBytes']!r}, "
        f"the write returned {answer['TotalSizeInBytes']!r}"
    )
    used.append(etag)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The ETag each UpdateKeys returns is the store's new current version: Describe reports it, and
    the next PutKey, DeleteKey or UpdateKeys accepts it as IfMatch without reading the store again."""
    _signer_available()
    arn = _ready_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    first = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    assert isinstance(first, str) and ETAG_SHAPE.fullmatch(first), (
        f"DescribeKeyValueStore returned an ETag of unexpected shape: {first!r}"
    )
    used = [first]
    batch_one = kvs.update_keys(
        KvsARN=arn, IfMatch=used[0],
        Puts=[{"Key": "alpha", "Value": "one"}, {"Key": "beta", "Value": "two"}],
    )
    _matches_describe(kvs, arn, batch_one, used, "the first UpdateKeys", 2)

    single = kvs.put_key(KvsARN=arn, Key="gamma", Value="three", IfMatch=batch_one["ETag"])
    _matches_describe(kvs, arn, single, used, "PutKey on the batch's ETag", 3)

    batch_two = kvs.update_keys(
        KvsARN=arn, IfMatch=single["ETag"],
        Puts=[{"Key": "alpha", "Value": "uno"}], Deletes=[{"Key": "beta"}],
    )
    _matches_describe(kvs, arn, batch_two, used, "the mixed UpdateKeys", 2)

    removal = kvs.delete_key(KvsARN=arn, Key="gamma", IfMatch=batch_two["ETag"])
    _matches_describe(kvs, arn, removal, used, "DeleteKey on the batch's ETag", 1)

    batch_three = kvs.update_keys(KvsARN=arn, IfMatch=removal["ETag"], Puts=[{"Key": "delta", "Value": "four"}])
    _matches_describe(kvs, arn, batch_three, used, "the last UpdateKeys", 2)

    items = {i["Key"]: i["Value"] for i in kvs.list_keys(KvsARN=arn, MaxResults=50)["Items"]}
    assert items == {"alpha": "uno", "delta": "four"}, f"ListKeys after the chain holds {items!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
