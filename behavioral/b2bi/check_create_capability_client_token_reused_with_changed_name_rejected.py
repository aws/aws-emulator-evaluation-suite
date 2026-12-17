"""create-capability-client-token-reused-with-changed-name-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-capability-client-token-reused-with-changed-name-rejected"
GROUP = "idempotency"
SERVICES = ["b2bi"]

_X12 = {"transactionSet": "X12_850", "version": "VERSION_4010"}
_TAG = [{"Key": "sim2real", "Value": "capability-client-token"}]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_bucket(ctx) -> str:
    """A fresh, tagged bucket the capability reads from and writes to."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-b2bi-tok-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    return bucket


def _active_transformer(ctx, b2bi) -> str:
    """An X12 850 inbound transformer switched to active, as a capability requires."""
    made = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-tok-tr-"),
        inputConversion={"fromFormat": "X12", "formatOptions": {"x12": dict(_X12)}},
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=_TAG,
    )
    tid = made["transformerId"]
    ctx.on_cleanup(
        _teardown(lambda: b2bi.delete_transformer(transformerId=tid), "ResourceNotFoundException")
    )
    b2bi.update_transformer(transformerId=tid, status="active")
    return tid


def _ids_named(b2bi, name: str) -> list[str]:
    """Ids of every capability called ``name``, across all pages."""
    found = []
    for page in b2bi.get_paginator("list_capabilities").paginate():
        found += [c["capabilityId"] for c in page["capabilities"] if c["name"] == name]
    return found


def _listed_with(b2bi, name: str, cap_id: str) -> list[str]:
    """Ids named ``name`` once the listing, which may show a create late, includes ``cap_id``."""
    deadline = time.monotonic() + 60
    while True:
        found = _ids_named(b2bi, name)
        if cap_id in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"ListCapabilities never showed {cap_id!r} under {name!r}: {found!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCapability replayed with its client token and identical input returns the first
    capability and makes no second one; the same token with a changed name is refused with
    ConflictException and creates nothing, while a fresh token creates that name."""
    b2bi = ctx.client("b2bi")
    bucket = _own_bucket(ctx)
    transformer_id = _active_transformer(ctx, b2bi)
    config = {
        "edi": {
            "type": {"x12Details": dict(_X12)},
            "inputLocation": {"bucketName": bucket, "key": "inbound/"},
            "outputLocation": {"bucketName": bucket, "key": "outbound/"},
            "transformerId": transformer_id,
            "capabilityDirection": "INBOUND",
        }
    }
    name = ctx.unique_name("sim2real-b2bi-tok-cap-")
    token = str(uuid.uuid4())

    def create(cap_name: str, client_token: str):
        return b2bi.create_capability(
            name=cap_name, type="edi", configuration=config, clientToken=client_token, tags=_TAG
        )

    first = create(name, token)
    cap_id = first["capabilityId"]
    ctx.on_cleanup(
        _teardown(lambda: b2bi.delete_capability(capabilityId=cap_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", cap_id), f"capabilityId has shape {cap_id!r}"
    arn_form = rf"arn:[^:]+:b2bi:{re.escape(ctx.region)}:{ctx.account}:capability/{re.escape(cap_id)}"
    assert re.fullmatch(arn_form, first["capabilityArn"]), (
        f"capabilityArn {first['capabilityArn']!r} does not name capability {cap_id!r} here"
    )

    replay = create(name, token)
    if replay["capabilityId"] != cap_id:
        extra = replay["capabilityId"]
        ctx.on_cleanup(
            _teardown(lambda: b2bi.delete_capability(capabilityId=extra), "ResourceNotFoundException")
        )
    got = (replay["capabilityId"], replay["capabilityArn"], replay["createdAt"])
    want = (cap_id, first["capabilityArn"], first["createdAt"])
    assert got == want, f"identical replay returned (id, arn, createdAt) {got!r}, first was {want!r}"
    named = _listed_with(b2bi, name, cap_id)
    assert named == [cap_id], f"capabilities named {name!r} after the replay: {named!r}"

    renamed = name + "-b"
    refused = _refusal(lambda: create(renamed, token))
    expected = ("ConflictException", "This clientToken has been used with a different request.")
    assert refused == expected, f"token reused with another name: expected {expected!r}, got {refused!r}"

    fresh = create(renamed, str(uuid.uuid4()))
    fresh_id = fresh["capabilityId"]
    ctx.on_cleanup(
        _teardown(lambda: b2bi.delete_capability(capabilityId=fresh_id), "ResourceNotFoundException")
    )
    assert fresh_id != cap_id, f"a fresh token returned the first capability {cap_id!r} again"
    # Once the listing shows the fresh capability, any made by the refused request shows too.
    under_new = _listed_with(b2bi, renamed, fresh_id)
    assert under_new == [fresh_id], (
        f"capabilities named {renamed!r} besides the fresh-token one: {under_new!r}"
    )
    read = b2bi.get_capability(capabilityId=fresh_id)
    assert read["name"] == renamed, f"fresh-token capability reads name {read['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
