"""create-policy-store-client-token-reuse-with-changed-parameters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-store-client-token-reuse-with-changed-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["verifiedpermissions"]


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _delete_store(avp, store_id: str) -> None:
    try:
        avp.delete_policy_store(policyStoreId=store_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stores_described(avp, descriptions: set) -> dict:
    """policyStoreId -> description for every listed store holding one of ``descriptions``."""
    found = {}
    for page in avp.get_paginator("list_policy_stores").paginate():
        for item in page["policyStores"]:
            if item.get("description") in descriptions:
                found[item["policyStoreId"]] = item["description"]
    return found


def _listing_until(avp, descriptions: set, wanted: set, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        found = _stores_described(avp, descriptions)
        if wanted <= set(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"ListPolicyStores never listed {sorted(wanted)!r}; saw {found!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replaying CreatePolicyStore with one client token and identical parameters returns the first
    store and makes no second; the same token with a changed description is refused with
    ConflictException and creates nothing, while a fresh token with that description succeeds.
    """
    avp = ctx.client("verifiedpermissions")
    token = re.sub(r"[^a-zA-Z0-9-]", "-", ctx.unique_name("token-"))[:64]
    description = ctx.unique_name("idem-")
    changed = f"{description}-changed"
    request = {
        "clientToken": token,
        "validationSettings": {"mode": "OFF"},
        "description": description,
        "tags": {"sim2real": CHECK},
    }

    first = avp.create_policy_store(**request)
    first_id = first["policyStoreId"]
    ctx.on_cleanup(lambda sid=first_id: _delete_store(avp, sid))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]+", first_id), f"policyStoreId has an unexpected form: {first_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:verifiedpermissions::{ctx.account}:policy-store/{re.escape(first_id)}", first["arn"]
    ), f"policy store ARN has an unexpected form: {first['arn']!r}"

    replay = avp.create_policy_store(**request)
    ctx.on_cleanup(lambda sid=replay["policyStoreId"]: _delete_store(avp, sid))
    for key in ("policyStoreId", "arn", "createdDate"):
        assert replay[key] == first[key], (
            f"an identical replay returned {key}={replay[key]!r}, the first call {first[key]!r}"
        )

    code, message = _refusal(lambda: avp.create_policy_store(**{**request, "description": changed}))
    assert (code, message) == (
        "ConflictException",
        "Resource was already created using this clientToken but with a different request payload",
    ), (
        f"reusing the token with a changed description gave {(code, message)!r}"
    )

    stored = avp.get_policy_store(policyStoreId=first_id)
    assert stored["description"] == description, (
        f"the refused replay changed the store's description to {stored.get('description')!r}"
    )

    control = avp.create_policy_store(**{**request, "clientToken": f"{token[:60]}-new", "description": changed})
    control_id = control["policyStoreId"]
    ctx.on_cleanup(lambda sid=control_id: _delete_store(avp, sid))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]+", control_id), f"the control policyStoreId has an unexpected form: {control_id!r}"
    assert re.fullmatch(
        rf"arn:[^:]+:verifiedpermissions::{ctx.account}:policy-store/{re.escape(control_id)}", control["arn"]
    ), f"the control store ARN has an unexpected form: {control['arn']!r}"
    assert control_id != first_id, f"a fresh token returned the first store {control_id!r} again"

    found = _listing_until(avp, {description, changed}, {first_id, control_id})
    assert found == {first_id: description, control_id: changed}, (
        f"stores with this run's descriptions: {found!r}; expected exactly the first and the control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
