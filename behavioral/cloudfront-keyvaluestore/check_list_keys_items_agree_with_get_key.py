"""list-keys-items-agree-with-get-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-keys-items-agree-with-get-key"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]

PAGE = 4
PAIRS = {
    "plain": "simple value",
    "empty-value": "",
    "unicode-éè": "café ☃ 日本",
    "path/like/key": "a/b/c",
    "spaces in key": "  padded  ",
    "json": '{"n": 1, "list": [true, null]}',
    "multi\nline": "line one\nline two",
    "UPPER": "upper-case key",
    "upper": "lower-case key",
    "long-value": "v" * 900,
}


def _kvs_store(ctx):
    """Create a key value store for this run, schedule its deletion, wait for READY."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvs-listget-")
    made = cf.create_key_value_store(Name=name, Comment="sim2real list and get agree",
                                     Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})["KeyValueStore"]
    arn = made["ARN"]
    assert re.fullmatch(rf"arn:aws(-[a-z]+)*:cloudfront::{ctx.account}:key-value-store/[0-9a-fA-F-]{{36}}", arn), (
        f"CreateKeyValueStore answered ARN {arn!r}"
    )
    assert arn.endswith("/" + made["Id"]), f"the ARN {arn!r} does not end in the store Id {made['Id']!r}"

    def _delete() -> None:
        try:
            cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound":
                raise

    ctx.on_cleanup(_delete)
    cap = ctx.time_left() or 300.0
    end = time.monotonic() + max(10.0, min(180.0, cap - 60.0))
    while True:
        st = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if st == "READY":
            return arn
        assert time.monotonic() < end, f"store remained {st!r}"
        time.sleep(2)


def _listed(kvs, arn):
    """Every (Key, Value) ListKeys returns, following NextToken with a small page size."""
    seen, token = [], None
    while True:
        args = {"KvsARN": arn, "MaxResults": PAGE}
        if token:
            args["NextToken"] = token
        page = kvs.list_keys(**args)
        items = page["Items"]
        assert len(items) <= PAGE, f"a page held {len(items)} items, over MaxResults {PAGE}"
        seen.extend((i["Key"], i["Value"]) for i in items)
        token = page.get("NextToken")
        if not token:
            return seen


def _listed_until(kvs, arn, expected):
    """Poll the full listing until it equals ``expected``; raise with the last listing."""
    stop = time.monotonic() + 60.0
    while True:
        seen = _listed(kvs, arn)
        if dict(seen) == expected:
            return seen
        assert time.monotonic() < stop, f"ListKeys never matched what was written; last saw {sorted(seen)!r:.300}"
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Each pair ListKeys pages out holds the Key and Value GetKey returns for that key, across
    unicode, empty, multi-line and large values and after an overwrite, so both reads see one store.
    """
    arn = _kvs_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")
    etag = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    wrote = kvs.update_keys(KvsARN=arn, IfMatch=etag, Puts=[{"Key": k, "Value": v} for k, v in PAIRS.items()])
    assert wrote["ItemCount"] == len(PAIRS), f"ItemCount {wrote['ItemCount']!r} after {len(PAIRS)} puts"

    expected = dict(PAIRS)
    seen = _listed_until(kvs, arn, expected)
    assert len(seen) == len(PAIRS), f"ListKeys returned {len(seen)} items for {len(PAIRS)} keys (duplicates?)"
    for key, value in seen:
        got = kvs.get_key(KvsARN=arn, Key=key)
        assert (got["Key"], got["Value"]) == (key, value), (
            f"ListKeys gave {key!r}={value!r:.60}, GetKey gave {got['Key']!r}={got['Value']!r:.60}"
        )
        assert got["ItemCount"] == len(PAIRS), f"GetKey ItemCount {got['ItemCount']!r}, expected {len(PAIRS)}"

    kvs.put_key(KvsARN=arn, Key="plain", Value="rewritten value", IfMatch=wrote["ETag"])
    expected["plain"] = "rewritten value"
    again = _listed_until(kvs, arn, expected)
    assert len(again) == len(PAIRS), f"after an overwrite ListKeys returned {len(again)} items for {len(PAIRS)} keys"
    plain = [value for key, value in again if key == "plain"]
    point = kvs.get_key(KvsARN=arn, Key="plain")
    assert plain == [point["Value"]] == ["rewritten value"], (
        f"after an overwrite ListKeys lists 'plain' as {plain!r}, GetKey shows {point['Value']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
