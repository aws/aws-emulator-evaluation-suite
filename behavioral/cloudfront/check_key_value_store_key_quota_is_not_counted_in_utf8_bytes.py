"""key-value-store-key-quota-is-not-counted-in-utf8-bytes."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-key-quota-is-not-counted-in-utf8-bytes"
GROUP = "limits"
SERVICES = ["cloudfront"]

# The documented key quota is 512; the euro sign encodes to three UTF-8 bytes, so 171 of them
# are 513 bytes, the length of the refused ASCII key.
_KEY_QUOTA = 512
_EURO = "\u20ac"
_WIDE_CHARS = 171

_KEY_QUOTA_REFUSAL = (
    "ServiceQuotaExceededException",
    "Limit exceeded: Maximum size of a key in a key value pair",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


def _drop_store(cf, name: str) -> None:
    cf.delete_key_value_store(Name=name, IfMatch=cf.describe_key_value_store(Name=name)["ETag"])


def _until_ready(cf, name: str, budget_s: float) -> None:
    """Poll the store until its status is READY; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if status == "READY":
            return
        time.sleep(2.0)
    raise AssertionError(f"store {name} did not reach READY in {budget_s:.0f}s; last status {status!r}")


def _all_keys(kvs, arn: str) -> set:
    keys, token = set(), None
    while True:
        page = kvs.list_keys(KvsARN=arn, **({"NextToken": token} if token else {}))
        keys |= {item["Key"] for item in page.get("Items", [])}
        token = page.get("NextToken")
        if not token:
            return keys


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """PutKey stores a 512-byte ASCII key and refuses a 513-byte one with the key quota, storing nothing,
    yet stores a key of 171 euro signs, also 513 UTF-8 bytes: the quota is not counted in UTF-8 bytes.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    # A server error is reported as it is, never retried.
    kvs = ctx.client("cloudfront-keyvaluestore", config=Config(retries={"total_max_attempts": 1}))

    name = ctx.unique_name("sim2real-kvskeyq-")
    arn = cf.create_key_value_store(Name=name, Comment="key byte quota")["KeyValueStore"]["ARN"]
    ctx.on_cleanup(_teardown(lambda: _drop_store(cf, name), "EntityNotFound"))
    left = ctx.time_left()
    left = 300.0 if left is None else left
    _until_ready(cf, name, max(30.0, min(180.0, left - 60.0)))

    wide = _EURO * _WIDE_CHARS
    wide_bytes = len(wide.encode("utf-8"))
    ascii_at = "a" * _KEY_QUOTA
    ascii_over = "a" * (_KEY_QUOTA + 1)

    etag = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    first = kvs.put_key(KvsARN=arn, Key=ascii_at, Value="at-quota", IfMatch=etag)
    assert first["ItemCount"] == 1, (
        f"a key of {_KEY_QUOTA} ASCII bytes left ItemCount {first['ItemCount']!r}, expected 1"
    )

    before = kvs.describe_key_value_store(KvsARN=arn)
    got = _refused(lambda: kvs.put_key(KvsARN=arn, Key=ascii_over, Value="over", IfMatch=before["ETag"]))
    assert got == _KEY_QUOTA_REFUSAL, (
        f"a key of {_KEY_QUOTA + 1} ASCII bytes answered {got!r}, expected {_KEY_QUOTA_REFUSAL!r}"
    )
    missing = _refused(lambda: kvs.get_key(KvsARN=arn, Key=ascii_over))
    assert missing == ("ResourceNotFoundException", "No such Key exists"), (
        f"GetKey on the refused {_KEY_QUOTA + 1}-byte key answered {missing!r}"
    )
    after = kvs.describe_key_value_store(KvsARN=arn)
    assert (after["ItemCount"], after["ETag"] == before["ETag"]) == (1, True), (
        f"the refused PutKey changed the store: ItemCount {after['ItemCount']!r}, "
        f"ETag unchanged {after['ETag'] == before['ETag']!r}"
    )

    # The same UTF-8 byte length as the refused key, in fewer characters, is stored.
    second = kvs.put_key(KvsARN=arn, Key=wide, Value="multi-byte", IfMatch=after["ETag"])
    assert second["ItemCount"] == 2, (
        f"a key of {_WIDE_CHARS} euro signs ({wide_bytes} UTF-8 bytes) left ItemCount "
        f"{second['ItemCount']!r}, expected 2"
    )

    for key, value in ((ascii_at, "at-quota"), (wide, "multi-byte")):
        stored = kvs.get_key(KvsARN=arn, Key=key)["Value"]
        assert stored == value, f"GetKey on the {len(key)}-character key returned {stored!r}, expected {value!r}"
    listed = _all_keys(kvs, arn)
    assert listed == {ascii_at, wide}, (
        f"ListKeys returned {len(listed)} key(s) of lengths {sorted(len(k) for k in listed)!r}, "
        f"expected the {_KEY_QUOTA}-character and {_WIDE_CHARS}-character keys"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
