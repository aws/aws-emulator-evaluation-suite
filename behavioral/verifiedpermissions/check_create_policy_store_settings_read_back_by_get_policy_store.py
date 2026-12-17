"""create-policy-store-settings-read-back-by-get-policy-store."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-store-settings-read-back-by-get-policy-store"
GROUP = "control-plane"
SERVICES = ["verifiedpermissions"]


def _unprotect_and_delete(avp, store_id: str, mode: str) -> None:
    """Turn deletion protection off, then delete; a store already gone is done.

    The delete waits out the protection change propagating, with a bounded backoff.
    """
    try:
        avp.update_policy_store(
            policyStoreId=store_id, validationSettings={"mode": mode}, deletionProtection="DISABLED"
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for attempt in range(8):
        try:
            avp.delete_policy_store(policyStoreId=store_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStateException" or attempt == 7:
                raise
        time.sleep(min(2.0 ** attempt, 8.0))


def _read_store(avp, store_id: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            return avp.get_policy_store(policyStoreId=store_id, tags=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(1.0)


def _listed_item(avp, store_id: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        for page in avp.get_paginator("list_policy_stores").paginate():
            for item in page["policyStores"]:
                if item["policyStoreId"] == store_id:
                    return item
        if time.monotonic() > deadline:
            raise AssertionError(f"ListPolicyStores never listed the store created as {store_id!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPolicyStore returns the deletion protection, description, tags and validation mode that
    CreatePolicyStore set, ListPolicyStores agrees, and a store created without them reads the
    documented default deletion protection DISABLED.
    """
    avp = ctx.client("verifiedpermissions")
    description = ctx.unique_name("settings-")
    sent_tags = {"sim2real": CHECK, "costcentre": "ledger-7"}

    created = avp.create_policy_store(
        validationSettings={"mode": "STRICT"},
        deletionProtection="ENABLED",
        description=description,
        tags=sent_tags,
    )
    store_id = created["policyStoreId"]
    ctx.on_cleanup(lambda sid=store_id: _unprotect_and_delete(avp, sid, "STRICT"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]+", store_id), f"policyStoreId has an unexpected form: {store_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:verifiedpermissions::{ctx.account}:policy-store/{re.escape(store_id)}", created["arn"]
    ), f"policy store ARN has an unexpected form: {created['arn']!r}"

    got = _read_store(avp, store_id)
    assert got["policyStoreId"] == store_id, f"GetPolicyStore answered for {got['policyStoreId']!r}"
    assert got["arn"] == created["arn"], f"GetPolicyStore arn {got['arn']!r}, create returned {created['arn']!r}"
    assert got["createdDate"] == created["createdDate"], (
        f"GetPolicyStore createdDate {got['createdDate']!r}, create returned {created['createdDate']!r}"
    )
    assert got.get("deletionProtection") == "ENABLED", f"deletionProtection reads {got.get('deletionProtection')!r}"
    assert got.get("description") == description, f"description reads {got.get('description')!r}"
    assert got.get("tags") == sent_tags, f"tags read {got.get('tags')!r}, sent {sent_tags!r}"
    assert got["validationSettings"] == {"mode": "STRICT"}, f"validationSettings read {got['validationSettings']!r}"

    item = _listed_item(avp, store_id)
    for key in ("arn", "createdDate", "description"):
        assert item.get(key) == got.get(key), (
            f"ListPolicyStores {key}={item.get(key)!r}, GetPolicyStore {key}={got.get(key)!r}"
        )

    plain = avp.create_policy_store(validationSettings={"mode": "OFF"}, tags={"sim2real": CHECK})
    plain_id = plain["policyStoreId"]
    ctx.on_cleanup(lambda sid=plain_id: _unprotect_and_delete(avp, sid, "OFF"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]+", plain_id), f"the plain policyStoreId has an unexpected form: {plain_id!r}"
    plain_got = _read_store(avp, plain_id)
    assert plain_got.get("deletionProtection") == "DISABLED", (
        f"a store created without deletionProtection reads {plain_got.get('deletionProtection')!r}"
    )
    assert plain_got["validationSettings"] == {"mode": "OFF"}, (
        f"the plain store's validationSettings read {plain_got['validationSettings']!r}"
    )
    assert plain_got.get("tags") == {"sim2real": CHECK}, f"the plain store's tags read {plain_got.get('tags')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
