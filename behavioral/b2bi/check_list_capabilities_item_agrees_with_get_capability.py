"""list-capabilities-item-agrees-with-get-capability."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-capabilities-item-agrees-with-get-capability"
GROUP = "listing"
SERVICES = ["b2bi"]

_SHARED = ("capabilityId", "createdAt", "modifiedAt", "name", "type")
_LABEL = [{"Key": "sim2real", "Value": "list-capabilities-agree"}]


def _undo(fn, missing: str):
    """Cleanup that runs ``fn`` and treats only ``missing`` as already deleted."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return run_undo


def _listed(b2bi, capability_id: str):
    for page in b2bi.get_paginator("list_capabilities").paginate():
        for item in page["capabilities"]:
            if item["capabilityId"] == capability_id:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a rename, the ListCapabilities entry for a capability carries the same id, name,
    type and created and modified timestamps as GetCapability reports for it."""
    b2bi = ctx.client("b2bi")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-b2bi-lc-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})

    x12 = {"transactionSet": "X12_997", "version": "VERSION_5010"}
    tr = b2bi.create_transformer(
        name=ctx.unique_name("sim2real-b2bi-lc-tr-"),
        inputConversion={"fromFormat": "X12", "formatOptions": {"x12": x12}},
        mapping={"templateLanguage": "JSONATA", "template": "$"},
        tags=_LABEL,
    )
    tid = tr["transformerId"]
    ctx.on_cleanup(_undo(lambda: b2bi.delete_transformer(transformerId=tid), "ResourceNotFoundException"))
    b2bi.update_transformer(transformerId=tid, status="active")

    name = ctx.unique_name("sim2real-b2bi-lc-cap-")
    cap = b2bi.create_capability(
        name=name,
        type="edi",
        configuration={
            "edi": {
                "type": {"x12Details": x12},
                "inputLocation": {"bucketName": bucket, "key": "acks-in/"},
                "outputLocation": {"bucketName": bucket, "key": "acks-out/"},
                "transformerId": tid,
                "capabilityDirection": "INBOUND",
            }
        },
        tags=_LABEL,
    )
    cid = cap["capabilityId"]
    ctx.on_cleanup(_undo(lambda: b2bi.delete_capability(capabilityId=cid), "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", cid), f"capabilityId has shape {cid!r}"

    new_name = name + "-acks"
    b2bi.update_capability(capabilityId=cid, name=new_name)
    detail = b2bi.get_capability(capabilityId=cid)
    assert (detail["name"], detail["type"]) == (new_name, "edi"), (
        f"GetCapability (name, type) = {(detail['name'], detail['type'])!r}"
    )
    assert "modifiedAt" in detail, f"a renamed capability reads no modifiedAt: {sorted(detail)!r}"

    # The listing may show the rename late; wait until it carries the new name.
    deadline = time.monotonic() + 60
    while True:
        item = _listed(b2bi, cid)
        if item is not None and item.get("name") == new_name:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListCapabilities never showed the renamed capability: {item!r}")
        time.sleep(2)

    listed = {k: item.get(k) for k in _SHARED}
    read = {k: detail.get(k) for k in _SHARED}
    assert listed == read, f"ListCapabilities entry {listed!r} differs from GetCapability {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
