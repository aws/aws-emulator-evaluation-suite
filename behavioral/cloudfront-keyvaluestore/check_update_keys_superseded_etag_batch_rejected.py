"""update-keys-superseded-etag-batch-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-keys-superseded-etag-batch-rejected"
GROUP = "optimistic-concurrency"
SERVICES = ["cloudfront-keyvaluestore"]

_PRECONDITION = ("ValidationException", "Pre-Condition failed during update of Key-Value-Store")
_MISSING_KEY = ("ResourceNotFoundException", "No such Key exists")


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
    name = ctx.unique_name("sim2real-kvs-stale-")
    made = cf.create_key_value_store(
        Name=name,
        Comment="sim2real superseded precondition batch",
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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateKeys whose IfMatch is a version superseded by a later PutKey is refused as a precondition
    failure, applies none of its puts or deletes and leaves the version alone; the same batch then
    succeeds with the ETag DescribeKeyValueStore reports."""
    _signer_available()
    arn = _ready_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    first = kvs.describe_key_value_store(KvsARN=arn)
    seeded = kvs.update_keys(
        KvsARN=arn,
        IfMatch=first["ETag"],
        Puts=[{"Key": "anchor", "Value": "stays"}, {"Key": "victim", "Value": "doomed-value"}],
    )
    assert seeded["ItemCount"] == 2, f"seeding two keys reported ItemCount {seeded['ItemCount']!r}, expected 2"
    superseded = seeded["ETag"]

    moved = kvs.put_key(KvsARN=arn, Key="bystander", Value="later-write", IfMatch=superseded)
    assert moved["ETag"] != superseded, f"PutKey left the store version at {superseded!r}"
    current = kvs.describe_key_value_store(KvsARN=arn)
    assert current["ETag"] == moved["ETag"], (
        f"DescribeKeyValueStore reports ETag {current['ETag']!r}, PutKey returned {moved['ETag']!r}"
    )

    batch = {
        "Puts": [{"Key": "newcomer", "Value": "held-by-batch"}],
        "Deletes": [{"Key": "victim"}],
    }
    got = _refusal(lambda: kvs.update_keys(KvsARN=arn, IfMatch=superseded, **batch))
    assert got == _PRECONDITION, f"UpdateKeys with a superseded IfMatch answered {got!r}, expected {_PRECONDITION!r}"

    after_refusal = kvs.describe_key_value_store(KvsARN=arn)
    assert after_refusal["ETag"] == current["ETag"], (
        f"the refused batch moved the version from {current['ETag']!r} to {after_refusal['ETag']!r}"
    )
    assert after_refusal["ItemCount"] == 3, (
        f"after the refused batch ItemCount is {after_refusal['ItemCount']!r}, expected 3 unchanged"
    )
    newcomer = _refusal(lambda: kvs.get_key(KvsARN=arn, Key="newcomer"))
    assert newcomer == _MISSING_KEY, f"the refused put is readable or answered {newcomer!r}"
    victim = kvs.get_key(KvsARN=arn, Key="victim")["Value"]
    assert victim == "doomed-value", f"the refused delete changed 'victim' to {victim!r}"

    applied = kvs.update_keys(KvsARN=arn, IfMatch=after_refusal["ETag"], **batch)
    assert applied["ItemCount"] == 3, f"the accepted batch reported ItemCount {applied['ItemCount']!r}, expected 3"
    assert applied["ETag"] not in (superseded, current["ETag"]), (
        f"the accepted batch returned a version already used: {applied['ETag']!r}"
    )
    landed = kvs.get_key(KvsARN=arn, Key="newcomer")["Value"]
    assert landed == "held-by-batch", f"the accepted put reads back {landed!r}"
    gone = _refusal(lambda: kvs.get_key(KvsARN=arn, Key="victim"))
    assert gone == _MISSING_KEY, f"the accepted delete left 'victim' readable or answered {gone!r}"
    listed = {item["Key"] for item in kvs.list_keys(KvsARN=arn, MaxResults=50)["Items"]}
    assert listed == {"anchor", "bystander", "newcomer"}, f"ListKeys holds {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
