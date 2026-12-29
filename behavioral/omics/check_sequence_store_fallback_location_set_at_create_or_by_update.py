"""sequence-store-fallback-location-set-at-create-or-by-update."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sequence-store-fallback-location-set-at-create-or-by-update"
GROUP = "storage"
SERVICES = ["omics"]

_READY = ("ACTIVE", "FAILED")
_OFF_PATTERN = (
    "1 validation error detected: Value at 'fallbackLocation' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: "
    "$|^s3://([a-z0-9][a-z0-9-.]{1,61}[a-z0-9])/?((.{1,1024})/)?"
)
_UNWRITABLE = (
    "Invalid input for field fallbackLocation. Ensure the location is valid, the bucket is owned by "
    "the same account as the store, and the service is allowed to write to that location."
)


def _refusal_of(call) -> tuple[str, str]:
    """(code, message) of the refusal; a call that is accepted fails, quoting its response."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {reply!r}")


def _create_expecting_refusal(ctx, omics, **request) -> tuple[str, str]:
    """Refusal of a CreateSequenceStore; a store it unexpectedly makes is still deleted."""
    def call():
        reply = omics.create_sequence_store(**request)
        ctx.on_cleanup(_delete_store(omics, reply["id"]))
        return reply

    return _refusal_of(call)


def _create_until_granted(ctx, omics, **request) -> dict:
    """CreateSequenceStore, retrying only the unwritable-location refusal while a new bucket
    policy propagates; the store it makes has its delete registered at once."""
    for attempt in range(8):
        try:
            reply = omics.create_sequence_store(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != ("ValidationException", _UNWRITABLE) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        ctx.on_cleanup(_delete_store(omics, reply["id"]))
        return reply
    raise AssertionError("CreateSequenceStore never accepted the granted bucket")


def _settle(read, done, budget_s: float, label: str):
    limit = time.monotonic() + budget_s
    while True:
        value = read()
        if value in done:
            return value
        if time.monotonic() > limit:
            raise AssertionError(f"{label} still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _store_state(omics, store_id: str) -> str:
    try:
        return omics.get_sequence_store(id=store_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_store(omics, store_id: str):
    def undo() -> None:
        # A store still being created refuses deletion; wait for it to settle first.
        _settle(lambda: _store_state(omics, store_id), _READY + ("GONE",), 300, "the store")
        try:
            omics.delete_sequence_store(id=store_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _settle(lambda: _store_state(omics, store_id), ("GONE",), 300, "the deleted store")

    return undo


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-seqfb-").lower()
    # us-east-1 takes no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop() -> None:
        # HealthOmics writes into a fallback bucket it validates, so empty it first.
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if keys:
                    errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                    if errors:
                        raise AssertionError(f"objects left in the fallback bucket: {errors[:3]!r}")
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "seqfb"}]})
    return name


def _grant_service_writes(ctx, bucket: str) -> None:
    """Let HealthOmics, acting for this account only, write objects into the bucket."""
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    ctx.client("s3").put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateSequenceStore refuses a fallback bucket HealthOmics may not write to; once granted it
    answers id, arn, name, creationTime and that fallbackLocation, which GetSequenceStore reads back,
    and a store made without one gains it through UpdateSequenceStore.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/create-sequence-store.html
    """
    omics = ctx.client("omics")
    bucket = _bucket(ctx)
    fallback = f"s3://{bucket}/fallback/"
    arn_head = f"arn:[^:]+:omics:{re.escape(ctx.region)}:{ctx.account}:sequenceStore/"

    with_name = ctx.unique_name("sim2real-seqfb-a-")
    got = _create_expecting_refusal(ctx, omics, name=with_name, fallbackLocation=fallback,
                                    tags={"sim2real": "seqfb"})
    assert got == ("ValidationException", _UNWRITABLE), (
        f"a fallback bucket the service may not write to got {got!r}")
    stray = [s for p in omics.get_paginator("list_sequence_stores").paginate(
        filter={"name": with_name}) for s in p.get("sequenceStores", [])]
    assert stray == [], f"the refused create still left store(s): {[s['id'] for s in stray]!r}"

    _grant_service_writes(ctx, bucket)
    made = _create_until_granted(ctx, omics, name=with_name, fallbackLocation=fallback,
                                 tags={"sim2real": "seqfb"})
    first_id = made["id"]
    assert re.fullmatch(r"[0-9]{10,36}", first_id), f"the store id {first_id!r} is not 10-36 digits"
    assert re.fullmatch(arn_head + re.escape(first_id), made["arn"]), (
        f"the store arn has the wrong form (length {len(made['arn'])})")
    assert made["name"] == with_name, f"the response named the store {made['name']!r}"
    assert isinstance(made["creationTime"], datetime.datetime), (
        f"creationTime came back as {made['creationTime']!r}")
    assert made.get("fallbackLocation") == fallback, (
        f"the response carries fallbackLocation {made.get('fallbackLocation')!r}, sent {fallback!r}")

    state = _settle(lambda: _store_state(omics, first_id), _READY, 300, "the first store")
    assert state == "ACTIVE", f"the first store settled {state!r}"
    read = omics.get_sequence_store(id=first_id)
    echoed = {k: read.get(k) for k in ("id", "arn", "name", "creationTime", "fallbackLocation")}
    expected = {k: made.get(k) for k in echoed}
    assert echoed == expected, f"GetSequenceStore read {echoed!r}, CreateSequenceStore said {expected!r}"

    # A location outside s3:// is refused and creates no store.
    bad_name = ctx.unique_name("sim2real-seqfb-bad-")
    got = _create_expecting_refusal(ctx, omics, name=bad_name,
                                    fallbackLocation=f"https://{bucket}/fallback/",
                                    tags={"sim2real": "seqfb"})
    assert got == ("ValidationException", _OFF_PATTERN), (
        f"a fallbackLocation that is not an s3:// URI got {got!r}")
    stray = [s for p in omics.get_paginator("list_sequence_stores").paginate(
        filter={"name": bad_name}) for s in p.get("sequenceStores", [])]
    assert stray == [], f"the refused create still left store(s): {[s['id'] for s in stray]!r}"

    plain_name = ctx.unique_name("sim2real-seqfb-b-")
    plain = omics.create_sequence_store(name=plain_name, tags={"sim2real": "seqfb"})
    second_id = plain["id"]
    ctx.on_cleanup(_delete_store(omics, second_id))
    assert re.fullmatch(r"[0-9]{10,36}", second_id), f"the store id {second_id!r} is not 10-36 digits"
    assert plain.get("fallbackLocation") is None, (
        f"a store made without a fallback answered {plain.get('fallbackLocation')!r}")
    state = _settle(lambda: _store_state(omics, second_id), _READY, 300, "the second store")
    assert state == "ACTIVE", f"the second store settled {state!r}"

    later = f"s3://{bucket}/later/"
    updated = omics.update_sequence_store(id=second_id, fallbackLocation=later)
    assert updated.get("fallbackLocation") == later, (
        f"UpdateSequenceStore answered fallbackLocation {updated.get('fallbackLocation')!r}")
    seen = _settle(lambda: omics.get_sequence_store(id=second_id).get("fallbackLocation"),
                   (later,), 120, "the updated store's fallbackLocation")
    assert seen == later, f"GetSequenceStore read fallbackLocation {seen!r}, expected {later!r}"

    def by_name() -> list:
        pages = omics.get_paginator("list_sequence_stores").paginate(filter={"name": plain_name})
        return [(s["id"], s.get("fallbackLocation")) for p in pages for s in p.get("sequenceStores", [])]

    want = [(second_id, later)]
    listed = _settle(by_name, (want,), 120, "ListSequenceStores by name")
    assert listed == want, f"ListSequenceStores by name read {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
