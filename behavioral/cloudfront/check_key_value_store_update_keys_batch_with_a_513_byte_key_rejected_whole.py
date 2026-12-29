"""key-value-store-update-keys-batch-with-a-513-byte-key-rejected-whole."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "key-value-store-update-keys-batch-with-a-513-byte-key-rejected-whole"
GROUP = "limits"
SERVICES = ["cloudfront"]

_KEY_QUOTA = 512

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
    """Delete the store with its current control-plane ETag."""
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
    """UpdateKeys refuses a batch holding one 513-byte key with the key quota and applies none of the
    batch, not even its valid puts or its delete; the batch with that key at 512 bytes applies whole.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    # A server error is reported as it is, never retried.
    kvs = ctx.client("cloudfront-keyvaluestore", config=Config(retries={"total_max_attempts": 1}))

    name = ctx.unique_name("sim2real-kvsbatchq-")
    arn = cf.create_key_value_store(Name=name, Comment="batch key quota")["KeyValueStore"]["ARN"]
    ctx.on_cleanup(_teardown(lambda: _drop_store(cf, name), "EntityNotFound"))
    left = ctx.time_left()
    left = 300.0 if left is None else left
    _until_ready(cf, name, max(30.0, min(180.0, left - 60.0)))

    seeded = kvs.put_key(KvsARN=arn, Key="seed", Value="kept",
                         IfMatch=kvs.describe_key_value_store(KvsARN=arn)["ETag"])
    assert seeded["ItemCount"] == 1, f"the seed PutKey left ItemCount {seeded['ItemCount']!r}, expected 1"

    over = "k" * (_KEY_QUOTA + 1)
    at = "k" * _KEY_QUOTA
    before = kvs.describe_key_value_store(KvsARN=arn)
    got = _refused(lambda: kvs.update_keys(
        KvsARN=arn, IfMatch=before["ETag"],
        Puts=[{"Key": "neighbour", "Value": "n"}, {"Key": over, "Value": "o"}],
        Deletes=[{"Key": "seed"}],
    ))
    assert got == _KEY_QUOTA_REFUSAL, (
        f"a batch with a {_KEY_QUOTA + 1}-byte key answered {got!r}, expected {_KEY_QUOTA_REFUSAL!r}"
    )
    after = kvs.describe_key_value_store(KvsARN=arn)
    assert (after["ItemCount"], after["ETag"] == before["ETag"]) == (1, True), (
        f"the refused batch changed the store: ItemCount {after['ItemCount']!r}, "
        f"ETag unchanged {after['ETag'] == before['ETag']!r}"
    )
    missing = _refused(lambda: kvs.get_key(KvsARN=arn, Key="neighbour"))
    assert missing == ("ResourceNotFoundException", "No such Key exists"), (
        f"the valid put of the refused batch is readable: GetKey answered {missing!r}"
    )
    kept = kvs.get_key(KvsARN=arn, Key="seed")["Value"]
    assert kept == "kept", f"the delete of the refused batch took effect: seed reads {kept!r}"

    applied = kvs.update_keys(
        KvsARN=arn, IfMatch=after["ETag"],
        Puts=[{"Key": "neighbour", "Value": "n"}, {"Key": at, "Value": "a"}],
        Deletes=[{"Key": "seed"}],
    )
    assert applied["ItemCount"] == 2, (
        f"the batch with a {_KEY_QUOTA}-byte key left ItemCount {applied['ItemCount']!r}, expected 2"
    )
    listed = _all_keys(kvs, arn)
    assert listed == {"neighbour", at}, (
        f"after the applied batch ListKeys holds {len(listed)} key(s) of lengths "
        f"{sorted(len(k) for k in listed)!r}, expected 'neighbour' and the {_KEY_QUOTA}-byte key"
    )
    stored = kvs.get_key(KvsARN=arn, Key=at)["Value"]
    assert stored == "a", f"GetKey on the {_KEY_QUOTA}-byte key returned {stored!r}, expected 'a'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
