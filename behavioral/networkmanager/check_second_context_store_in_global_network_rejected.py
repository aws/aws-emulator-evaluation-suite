"""second-context-store-in-global-network-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "second-context-store-in-global-network-rejected"
GROUP = "context-store"
SERVICES = ["networkmanager"]


def _until(read, done, *, budget_s: float = 300.0, step_s: float = 2.0):
    """Repeat ``read`` until ``done`` accepts its answer; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no settled answer within {budget_s}s; last answer {value!r}")
        time.sleep(step_s)


def _refusal(call):
    """``(code, message)`` of the refused call; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_network(nm, gn_id) -> None:
    """Delete the global network and wait until DescribeGlobalNetworks no longer returns it."""
    try:
        nm.delete_global_network(GlobalNetworkId=gn_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"],
        lambda found: found == [], budget_s=600.0, step_s=2.0,
    )


def _store_state(nm, store_id):
    try:
        return nm.get_context_store(ContextStoreId=store_id)["ContextStore"]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "DELETED"
        raise


def _retire_store(nm, store_id) -> None:
    """Delete a context store unless it is already DELETED, then wait for DELETED."""
    if _store_state(nm, store_id) == "DELETED":
        return
    _until(lambda: _store_state(nm, store_id), lambda s: s in ("AVAILABLE", "DELETED"), budget_s=600.0)
    if _store_state(nm, store_id) == "AVAILABLE":
        nm.delete_context_store(ContextStoreId=store_id)
    _until(lambda: _store_state(nm, store_id), lambda s: s == "DELETED", budget_s=600.0)


def _store_ids_in(nm, gn_id) -> dict:
    found = {}
    kwargs = {"GlobalNetworkId": gn_id}
    while True:
        page = nm.list_context_stores(**kwargs)
        for store in page.get("ContextStores", []):
            found[store["ContextStoreId"]] = store["State"]
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A global network holds one context store: a second create is refused while the first lives,
    nothing new is listed, and the same create succeeds once the first store is DELETED.

    Reference: https://docs.aws.amazon.com/network-manager/latest/tgwnm/create-context-store.html
    """
    nm = ctx.client("networkmanager")
    label = ctx.unique_name("sim2real-csone-")
    gn_id = nm.create_global_network(
        Description=label, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["GlobalNetwork"]["GlobalNetworkId"]
    ctx.on_cleanup(lambda g=gn_id: _drop_network(nm, g))
    assert re.fullmatch(r"global-network-[0-9a-f]{8,17}", gn_id), f"global network id {gn_id!r}"
    _until(
        lambda: nm.describe_global_networks(GlobalNetworkIds=[gn_id])["GlobalNetworks"][0]["State"],
        lambda s: s == "AVAILABLE",
    )

    first = nm.create_context_store(
        GlobalNetworkId=gn_id, Description=f"{label}-first",
        Tags=[{"Key": "sim2real", "Value": CHECK}], ClientToken=str(uuid.uuid4()),
    )["ContextStore"]["ContextStoreId"]
    ctx.on_cleanup(lambda s=first: _retire_store(nm, s))
    assert re.fullmatch(r"context-store-[0-9a-f]{8,17}", first), f"first context store id {first!r}"
    _until(lambda: _store_state(nm, first), lambda s: s == "AVAILABLE", budget_s=600.0)

    second_token = str(uuid.uuid4())

    def second_create():
        return nm.create_context_store(
            GlobalNetworkId=gn_id, Description=f"{label}-second",
            Tags=[{"Key": "sim2real", "Value": CHECK}], ClientToken=second_token,
        )

    got = _refusal(second_create)
    # One context store per global network is a fixed rule of the service, not an adjustable quota.
    assert got == ("ServiceQuotaExceededException", "Maximum allowed resources exceeded."), (
        f"a second context store in one global network answered {got!r}"
    )
    listed = _store_ids_in(nm, gn_id)
    assert listed == {first: "AVAILABLE"}, (
        f"after the refused create the network lists {listed!r}, expected only the first store AVAILABLE"
    )

    nm.delete_context_store(ContextStoreId=first)
    _until(lambda: _store_state(nm, first), lambda s: s == "DELETED", budget_s=600.0)

    second = second_create()["ContextStore"]["ContextStoreId"]
    ctx.on_cleanup(lambda s=second: _retire_store(nm, s))
    assert re.fullmatch(r"context-store-[0-9a-f]{8,17}", second), f"second context store id {second!r}"
    assert second != first, "the create after the delete returned the deleted store's id"
    _until(lambda: _store_state(nm, second), lambda s: s == "AVAILABLE", budget_s=600.0)
    listed = _until(lambda: _store_ids_in(nm, gn_id), lambda m: m.get(second) == "AVAILABLE")
    assert listed == {first: "DELETED", second: "AVAILABLE"}, (
        f"the network lists {listed!r}, expected the first store DELETED and the second AVAILABLE"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
