"""list-keys-full-page-of-fifty-then-remainder."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-keys-full-page-of-fifty-then-remainder"
GROUP = "data-plane"
SERVICES = ["cloudfront-keyvaluestore"]

_TOTAL = 53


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
    name = ctx.unique_name("sim2real-kvs-page50-")
    made = cf.create_key_value_store(
        Name=name,
        Comment="sim2real maximum page size",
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
    """ListKeys with MaxResults at its maximum of 50 over 53 keys returns exactly 50 pairs and a
    NextToken, and the token's page returns the other 3 with none repeated and no further token."""
    _signer_available()
    arn = _ready_store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")

    wanted = {f"item-{i:02d}": f"payload-{i * 7}" for i in range(_TOTAL)}
    pairs = [{"Key": k, "Value": v} for k, v in wanted.items()]
    start = kvs.describe_key_value_store(KvsARN=arn)
    head = kvs.update_keys(KvsARN=arn, IfMatch=start["ETag"], Puts=pairs[:50])
    tail = kvs.update_keys(KvsARN=arn, IfMatch=head["ETag"], Puts=pairs[50:])
    assert tail["ItemCount"] == _TOTAL, f"after seeding, ItemCount is {tail['ItemCount']!r}, expected {_TOTAL}"

    first = kvs.list_keys(KvsARN=arn, MaxResults=50)
    assert len(first["Items"]) == 50, f"the first page holds {len(first['Items'])} pairs, expected 50"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"a full page over {_TOTAL} keys returned NextToken {token!r}"

    second = kvs.list_keys(KvsARN=arn, MaxResults=50, NextToken=token)
    assert len(second["Items"]) == _TOTAL - 50, (
        f"the second page holds {len(second['Items'])} pairs, expected {_TOTAL - 50}"
    )
    assert not second.get("NextToken"), f"the last page still returned NextToken {second.get('NextToken')!r}"

    seen = [(i["Key"], i["Value"]) for i in first["Items"] + second["Items"]]
    assert len({k for k, _ in seen}) == len(seen), f"a key appears on both pages: {sorted(k for k, _ in seen)!r}"
    assert dict(seen) == wanted, (
        f"the pages differ from what was written: missing {sorted(set(wanted) - dict(seen).keys())!r}, "
        f"wrong values {sorted(k for k, v in seen if wanted.get(k) != v)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
