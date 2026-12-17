"""list-policy-store-aliases-small-pages-concatenate-to-full-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-policy-store-aliases-small-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["verifiedpermissions"]

_ALIAS_COUNT = 5
_PAGE = 2


def _drop(undo, *not_found: str):
    """A cleanup that raises on any failure except the resource's own not-found codes."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _walk(avp, store_id: str, page_size: int) -> list[list[dict]]:
    """Every page ListPolicyStoreAliases returns for one store, following nextToken to the end."""
    pages: list[list[dict]] = []
    kwargs = {"filter": {"policyStoreId": store_id}, "maxResults": page_size}
    for _ in range(40):
        resp = avp.list_policy_store_aliases(**kwargs)
        pages.append(resp["policyStoreAliases"])
        token = resp.get("nextToken")
        if not token:
            return pages
        assert 1 <= len(token) <= 8000, f"nextToken length {len(token)} is outside 1..8000"
        kwargs["nextToken"] = token
    raise AssertionError(f"ListPolicyStoreAliases still returned a nextToken after {len(pages)} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPolicyStoreAliases paged two at a time yields pages whose concatenation is the same alias set
    the one-page listing returns, each alias exactly once, with no page above maxResults.
    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-store-aliases-retrieve.html
    """
    avp = ctx.client("verifiedpermissions")
    store_id = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description="sim2real alias paging store",
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    ctx.on_cleanup(_drop(lambda: avp.delete_policy_store(policyStoreId=store_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(r"[a-zA-Z0-9-/_]{1,200}", store_id), f"policyStoreId has shape {store_id!r}"

    base = ctx.unique_name("sim2real-pg-")
    names = []
    for i in range(_ALIAS_COUNT):
        alias = f"policy-store-alias/{base}-{i}"
        avp.create_policy_store_alias(aliasName=alias, policyStoreId=store_id)
        ctx.on_cleanup(_drop(
            lambda a=alias: avp.delete_policy_store_alias(aliasName=a, deletionMode="HardDelete"),
            "ResourceNotFoundException",
        ))
        names.append(alias)
    want = set(names)

    # Aliases propagate eventually: wait until one full listing holds all of them.
    deadline = time.monotonic() + 60
    while True:
        full_pages = _walk(avp, store_id, 50)
        full = [a for page in full_pages for a in page]
        if {a["aliasName"] for a in full} == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    full_names = [a["aliasName"] for a in full]
    assert sorted(full_names) == sorted(names), (
        f"the maxResults=50 listing of the store holds {sorted(full_names)!r}, expected {sorted(names)!r}"
    )
    arn_re = re.compile(
        rf"arn:[^:]+:verifiedpermissions:{re.escape(ctx.region)}:{ctx.account}:(policy-store-alias/.+)"
    )
    for item in full:
        m = arn_re.fullmatch(item["aliasArn"])
        assert m and m.group(1) == item["aliasName"], (
            f"aliasArn of {item['aliasName']!r} does not name it in this account and Region: shape "
            f"{item['aliasArn'].split(':')[2:3]!r}"
        )
        assert (item["policyStoreId"], item["state"]) == (store_id, "Active"), (
            f"{item['aliasName']!r} lists policyStoreId/state {(item['policyStoreId'], item['state'])!r}"
        )

    small_pages = _walk(avp, store_id, _PAGE)
    sizes = [len(p) for p in small_pages]
    assert all(s <= _PAGE for s in sizes), f"maxResults={_PAGE} returned page sizes {sizes!r}"
    assert len(small_pages) >= -(-_ALIAS_COUNT // _PAGE), (
        f"{_ALIAS_COUNT} aliases at maxResults={_PAGE} came back in only {len(small_pages)} pages: {sizes!r}"
    )
    paged_names = [a["aliasName"] for page in small_pages for a in page]
    assert len(paged_names) == len(set(paged_names)), (
        f"the paged listing returned an alias more than once: {sorted(paged_names)!r}"
    )
    assert set(paged_names) == set(full_names), (
        f"the pages concatenate to {sorted(paged_names)!r}, the one-page listing is {sorted(full_names)!r}"
    )
    by_name = {a["aliasName"]: a for a in full}
    for page in small_pages:
        for item in page:
            assert item == by_name[item["aliasName"]], (
                f"{item['aliasName']!r} differs between the paged and one-page listings: "
                f"{item!r} vs {by_name[item['aliasName']]!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
