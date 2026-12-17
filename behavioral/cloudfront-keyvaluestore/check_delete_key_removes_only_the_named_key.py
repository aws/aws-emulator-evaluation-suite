"""delete-key-removes-only-the-named-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-key-removes-only-the-named-key"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]

_NEIGHBOURS = {
    "route1": "longer-name",
    "Route": "other-case",
    "rout": "shorter-name",
    "route/child": "path-below",
}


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
    name = ctx.unique_name("sim2real-kvs-delone-")
    made = cf.create_key_value_store(
        Name=name,
        Comment="sim2real exact key delete",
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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteKey removes exactly the key it names: keys that extend, shorten, nest under or differ
    only in case from it keep their values and stay listed."""
    _signer_available()
    arn = _ready_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    start = kvs.describe_key_value_store(KvsARN=arn)
    puts = [{"Key": "route", "Value": "exact-name"}] + [{"Key": k, "Value": v} for k, v in _NEIGHBOURS.items()]
    seeded = kvs.update_keys(KvsARN=arn, IfMatch=start["ETag"], Puts=puts)
    assert seeded["ItemCount"] == 5, f"seeding five keys reported ItemCount {seeded['ItemCount']!r}"
    before = kvs.get_key(KvsARN=arn, Key="route")["Value"]
    assert before == "exact-name", f"'route' reads {before!r} before the delete"

    deleted = kvs.delete_key(KvsARN=arn, Key="route", IfMatch=seeded["ETag"])
    assert deleted["ItemCount"] == 4, f"DeleteKey reported ItemCount {deleted['ItemCount']!r}, expected 4"

    missing = _refusal(lambda: kvs.get_key(KvsARN=arn, Key="route"))
    assert missing == ("ResourceNotFoundException", "No such Key exists"), (
        f"GetKey of the deleted key answered {missing!r}"
    )
    for key, value in _NEIGHBOURS.items():
        got = kvs.get_key(KvsARN=arn, Key=key)["Value"]
        assert got == value, f"neighbour {key!r} reads {got!r} after deleting 'route', expected {value!r}"
    listed = {i["Key"]: i["Value"] for i in kvs.list_keys(KvsARN=arn, MaxResults=50)["Items"]}
    assert listed == _NEIGHBOURS, f"ListKeys after the delete holds {listed!r}, expected {_NEIGHBOURS!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
