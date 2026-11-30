"""list-api-keys-single-item-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-api-keys-single-item-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["appsync"]

_KEY_DESCRIPTIONS = ("sim2real key one", "sim2real key two", "sim2real key three")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(appsync, api_id: str, **limit) -> list[list[dict]]:
    """ListApiKeys page by page until no nextToken comes back."""
    out: list[list[dict]] = []
    request = {"apiId": api_id, **limit}
    while len(out) < 50:
        resp = appsync.list_api_keys(**request)
        out.append(resp["apiKeys"])
        if not resp.get("nextToken"):
            return out
        request["nextToken"] = resp["nextToken"]
    raise AssertionError(f"ListApiKeys had not ended after {len(out)} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApiKeys with maxResults=1 walks every key of the API exactly once, never more than one per
    page, and the walked records equal what a single unpaged listing returns for each key.
    """
    appsync = ctx.client("appsync")
    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-keypages-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    descriptions: dict[str, str] = {}
    for text in _KEY_DESCRIPTIONS:
        key_id = appsync.create_api_key(apiId=api_id, description=text)["apiKey"]["id"]
        ctx.on_cleanup(
            _teardown(
                lambda kid=key_id: appsync.delete_api_key(apiId=api_id, id=kid),
                "NotFoundException",
            )
        )
        descriptions[key_id] = text

    # A list read right after the creates may lag; wait until it shows every key.
    deadline = time.monotonic() + 60
    while True:
        whole = [k for page in _pages(appsync, api_id) for k in page]
        if set(descriptions) <= {k["id"] for k in whole}:
            break
        assert time.monotonic() < deadline, (
            f"after 60s the unpaged list shows {len(whole)} of {len(descriptions)} created keys"
        )
        time.sleep(2)
    reference = {k["id"]: k for k in whole}
    assert len(reference) == len(whole) == len(descriptions), (
        f"the unpaged list returned {len(whole)} row(s) for {len(reference)} distinct key(s); "
        f"the API holds {len(descriptions)}"
    )

    walked = _pages(appsync, api_id, maxResults=1)
    widths = [len(p) for p in walked]
    assert max(widths) <= 1, f"maxResults=1 produced pages of sizes {widths!r}"
    seen = [k["id"] for page in walked for k in page]
    order = [descriptions.get(i, "<foreign>") for i in seen]
    assert len(seen) == len(set(seen)), f"a key was returned on two pages; page order {order!r}"
    assert set(seen) == set(descriptions), (
        f"the walk returned {sorted(order)!r}, expected {sorted(_KEY_DESCRIPTIONS)!r}"
    )
    for page in walked:
        for key in page:
            assert key == reference[key["id"]], (
                f"key {descriptions[key['id']]!r} reads differently on its page: fields "
                f"{sorted(f for f in set(key) | set(reference[key['id']]) if key.get(f) != reference[key['id']].get(f))!r}"
            )
    assert sorted(k["description"] for page in walked for k in page) == sorted(_KEY_DESCRIPTIONS), (
        f"descriptions walked {sorted(order)!r}, expected {sorted(_KEY_DESCRIPTIONS)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
