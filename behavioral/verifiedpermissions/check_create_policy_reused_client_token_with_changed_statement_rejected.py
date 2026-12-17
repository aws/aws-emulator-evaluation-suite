"""create-policy-reused-client-token-with-changed-statement-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-reused-client-token-with-changed-statement-rejected"
GROUP = "idempotency"
SERVICES = ["verifiedpermissions"]

_READ = 'permit(principal == Lib::Member::"ada", action == Lib::Action::"borrow", resource);'
_RENEW = 'permit(principal == Lib::Member::"ada", action == Lib::Action::"renew", resource);'


def _drop(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {got!r}")


def _policy_ids(avp, store_id: str) -> list[str]:
    ids = []
    for page in avp.get_paginator("list_policies").paginate(policyStoreId=store_id):
        ids.extend(p["policyId"] for p in page["policies"])
    return ids


def _settled_ids(avp, store_id: str, want: set[str]) -> list[str]:
    """The store's policy ids, polled until they hold ``want`` (policies list eventually)."""
    deadline = time.monotonic() + 60
    while True:
        ids = _policy_ids(avp, store_id)
        if want <= set(ids) or time.monotonic() > deadline:
            return ids
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreatePolicy retried with the same clientToken and a changed statement is a ConflictException that
    stores nothing and leaves the first policy as written; the identical retry returns that policy,
    and the changed statement under a fresh token is created.
    """
    avp = ctx.client("verifiedpermissions")
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description="sim2real policy token store",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store(policyStoreId=store_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", store_id), f"policyStoreId has shape {store_id!r}"

    token = str(uuid.uuid4())
    first = avp.create_policy(policyStoreId=store_id, clientToken=token,
                              definition={"static": {"statement": _READ}})
    pid = first["policyId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy(policyStoreId=store_id, policyId=pid),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", pid), f"policyId has shape {pid!r}"

    same = avp.create_policy(policyStoreId=store_id, clientToken=token,
                             definition={"static": {"statement": _READ}})
    assert (same["policyId"], same["createdDate"]) == (pid, first["createdDate"]), (
        f"the identical retry answered policy/createdDate {(same['policyId'], same['createdDate'])!r}, "
        f"expected the first call's {(pid, first['createdDate'])!r}"
    )

    got = _refusal(lambda: avp.create_policy(policyStoreId=store_id, clientToken=token,
                                             definition={"static": {"statement": _RENEW}}))
    assert got == ("ConflictException", "Resource was already created using this clientToken but with a different request payload"), (
        f"reusing the clientToken with a changed statement answered {got!r}"
    )

    kept = avp.get_policy(policyStoreId=store_id, policyId=pid)["definition"]["static"]["statement"]
    assert kept == _READ, f"the refused retry changed the stored statement to {kept!r}"

    fresh = avp.create_policy(policyStoreId=store_id, clientToken=str(uuid.uuid4()),
                              definition={"static": {"statement": _RENEW}})
    pid2 = fresh["policyId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy(policyStoreId=store_id, policyId=pid2),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", pid2), f"policyId has shape {pid2!r}"
    assert pid2 != pid, f"the changed statement under a fresh token returned the existing policy {pid2!r}"
    # The fresh-token policy is written after the refused retry, so once it lists, anything that
    # retry stored lists too; the exact set then shows the refusal stored nothing.
    held = _settled_ids(avp, store_id, {pid, pid2})
    assert sorted(held) == sorted([pid, pid2]), (
        f"the store holds policies {sorted(held)!r}, expected exactly {sorted([pid, pid2])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
