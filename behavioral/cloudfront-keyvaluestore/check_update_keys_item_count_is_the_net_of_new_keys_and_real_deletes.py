"""update-keys-item-count-is-the-net-of-new-keys-and-real-deletes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-keys-item-count-is-the-net-of-new-keys-and-real-deletes"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]


_SEED = {"keep": "k-0", "rewrite": "r-0", "drop": "d-0"}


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
    name = ctx.unique_name("sim2real-kvs-uc-")
    store = cf.create_key_value_store(Name=name, Comment="sim2real batch item accounting")["KeyValueStore"]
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


def _listed(kvs, arn):
    """Every key-value pair in the store, following NextToken to the end."""
    pairs, token = {}, None
    while True:
        page = kvs.list_keys(KvsARN=arn, MaxResults=50, **({"NextToken": token} if token else {}))
        pairs.update({item["Key"]: item["Value"] for item in page["Items"]})
        token = page.get("NextToken")
        if not token:
            return pairs


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateKeys reports ItemCount as the store's pair count after the batch: an overwrite of an
    existing key adds nothing, a delete of an absent key removes nothing, and only new keys and
    deletes of stored keys move it, matching DescribeKeyValueStore and ListKeys.
    """
    arn = _new_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    etag = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    seeded = kvs.update_keys(KvsARN=arn, IfMatch=etag,
                             Puts=[{"Key": k, "Value": v} for k, v in _SEED.items()])
    assert seeded["ItemCount"] == len(_SEED), (
        f"seeding {len(_SEED)} keys reported ItemCount {seeded['ItemCount']!r}"
    )

    overwrite = kvs.update_keys(KvsARN=arn, IfMatch=seeded["ETag"],
                                Puts=[{"Key": "rewrite", "Value": "r-1"}])
    assert overwrite["ItemCount"] == len(_SEED), (
        f"overwriting one stored key moved ItemCount from {len(_SEED)} to {overwrite['ItemCount']!r}"
    )
    absent = kvs.update_keys(KvsARN=arn, IfMatch=overwrite["ETag"], Puts=[],
                             Deletes=[{"Key": "never-stored"}])
    assert absent["ItemCount"] == len(_SEED), (
        f"deleting a key never stored moved ItemCount from {len(_SEED)} to {absent['ItemCount']!r}"
    )

    puts = {"rewrite": "r-2", "fresh-a": "a-1"}
    deletes = ["drop", "never-stored", "also-absent"]
    expected = dict(_SEED)
    expected.update(puts)
    for key in deletes:
        expected.pop(key, None)
    naive = len(_SEED) + len(puts) - len(deletes)

    batch = kvs.update_keys(KvsARN=arn, IfMatch=absent["ETag"],
                            Puts=[{"Key": k, "Value": v} for k, v in puts.items()],
                            Deletes=[{"Key": k} for k in deletes])
    assert batch["ItemCount"] == len(expected), (
        f"after the mixed batch ItemCount is {batch['ItemCount']!r}, the store should hold "
        f"{len(expected)} (counting every put and delete would give {naive})"
    )

    described = kvs.describe_key_value_store(KvsARN=arn)
    assert described["ItemCount"] == batch["ItemCount"], (
        f"DescribeKeyValueStore ItemCount {described['ItemCount']!r} differs from the batch's "
        f"{batch['ItemCount']!r}"
    )
    assert described["ETag"] == batch["ETag"], (
        f"DescribeKeyValueStore version {described['ETag']!r} is not the batch's {batch['ETag']!r}"
    )
    stored = _listed(kvs, arn)
    assert stored == expected, f"ListKeys holds {stored!r}, expected {expected!r}"

    emptied = kvs.update_keys(KvsARN=arn, IfMatch=batch["ETag"], Puts=[],
                              Deletes=[{"Key": k} for k in sorted(expected)])
    assert emptied["ItemCount"] == 0, (
        f"deleting all {len(expected)} stored keys left ItemCount {emptied['ItemCount']!r}"
    )
    gone = _refusal(lambda: kvs.get_key(KvsARN=arn, Key="rewrite"))
    assert gone == ("ResourceNotFoundException", "No such Key exists"), (
        f"GetKey after emptying the store answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
