"""update-keys-put-key-of-1024-and-1025-chars-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-keys-put-key-of-1024-and-1025-chars-rejected"
GROUP = "key-length"
SERVICES = ["cloudfront-keyvaluestore"]

MODEL_MAX_KEY_LEN = 1024


def _refusal(call):
    """(code, message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _store(ctx):
    """A new key value store that has reached READY, deleted at the end."""
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-kvs-putlen-")
    made = cf.create_key_value_store(Name=name, Comment="sim2real key length bounds",
                                     Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]})
    arn = made["KeyValueStore"]["ARN"]
    assert re.fullmatch(rf"arn:aws(-[a-z]+)*:cloudfront::{ctx.account}:key-value-store/[0-9a-fA-F-]{{36}}", arn), (
        f"CreateKeyValueStore answered ARN {arn!r}"
    )
    assert arn.endswith("/" + made["KeyValueStore"]["Id"]), (
        f"the ARN {arn!r} does not end in the store Id {made['KeyValueStore']['Id']!r}"
    )

    def _remove() -> None:
        try:
            etag = cf.describe_key_value_store(Name=name)["ETag"]
            cf.delete_key_value_store(Name=name, IfMatch=etag)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFound":
                raise

    ctx.on_cleanup(_remove)
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    status = None
    while True:
        status = cf.describe_key_value_store(Name=name)["KeyValueStore"]["Status"]
        if status == "READY":
            return arn
        assert time.monotonic() < deadline, f"store stayed in status {status!r}, never READY"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateKeys refuses a Puts key at the model's 1024-character maximum with the key-size quota and
    one of 1025 characters with the length validation; after each refusal its valid neighbour is
    absent and the store's item count and ETag are unchanged.
    """
    arn = _store(ctx)
    kvs = ctx.client("cloudfront-keyvaluestore")
    etag0 = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    ok = kvs.update_keys(KvsARN=arn, IfMatch=etag0, Puts=[{"Key": "anchor", "Value": "a"}])
    assert ok["ItemCount"] == 1, f"expected ItemCount 1 after one put, got {ok['ItemCount']!r}"
    etag1 = kvs.describe_key_value_store(KvsARN=arn)["ETag"]
    assert etag1 and etag1 != etag0, f"the accepted batch did not move the ETag: {etag0!r} -> {etag1!r}"

    def _unchanged(after_what: str) -> None:
        absent = _refusal(lambda: kvs.get_key(KvsARN=arn, Key="fresh"))
        assert absent == ("ResourceNotFoundException", "No such Key exists"), (
            f"the valid neighbour in the refused {after_what} batch was readable: {absent!r}"
        )
        after = kvs.describe_key_value_store(KvsARN=arn)
        assert (after["ItemCount"], after["ETag"]) == (1, etag1), (
            f"the refused {after_what} batch changed the store: ItemCount {after['ItemCount']!r}, "
            f"ETag moved {after['ETag'] != etag1!r}"
        )

    at_model_max = "q" * MODEL_MAX_KEY_LEN
    got = _refusal(lambda: kvs.update_keys(
        KvsARN=arn, IfMatch=etag1,
        Puts=[{"Key": "fresh", "Value": "x"}, {"Key": at_model_max, "Value": "x"}]))
    assert got == ("ServiceQuotaExceededException",
                   "Limit exceeded: Maximum size of a key in a key value pair"), (
        f"a {MODEL_MAX_KEY_LEN}-character key answered {got!r}"
    )
    _unchanged(f"{MODEL_MAX_KEY_LEN}-character")

    past_model_max = "q" * (MODEL_MAX_KEY_LEN + 1)
    got = _refusal(lambda: kvs.update_keys(
        KvsARN=arn, IfMatch=etag1,
        Puts=[{"Key": "fresh", "Value": "x"}, {"Key": past_model_max, "Value": "x"}]))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{past_model_max}' at 'puts.2.member.key' failed to "
        f"satisfy constraint: Member must have length less than or equal to {MODEL_MAX_KEY_LEN}",
    )
    assert got == expected, f"a {MODEL_MAX_KEY_LEN + 1}-character key answered {got[0]!r}: {got[1]!r:.300}"
    _unchanged(f"{MODEL_MAX_KEY_LEN + 1}-character")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
