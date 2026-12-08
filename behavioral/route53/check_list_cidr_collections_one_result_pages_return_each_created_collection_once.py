"""list-cidr-collections-one-result-pages-return-each-created-collection-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-cidr-collections-one-result-pages-return-each-created-collection-once"
GROUP = "pagination"
SERVICES = ["route53"]

_COLLECTION_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _pages(r53, **page) -> list[dict]:
    """Every ListCidrCollections page, following NextToken until a page carries none."""
    out: list[dict] = []
    token = None
    while True:
        kwargs = dict(page)
        if token is not None:
            kwargs["NextToken"] = token
        resp = r53.list_cidr_collections(**kwargs)
        out.append(resp)
        token = resp.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCidrCollections read one collection per page returns each created collection exactly
    once, with the same name and version the unpaged read returns.
    """
    r53 = ctx.client("route53")

    own: dict[str, str] = {}
    for _ in range(3):
        name = ctx.unique_name("sim2real-pgcc-")
        coll = r53.create_cidr_collection(Name=name, CallerReference=name)["Collection"]
        coll_id = coll["Id"]
        ctx.on_cleanup(_teardown(lambda cid=coll_id: r53.delete_cidr_collection(Id=cid), "NoSuchCidrCollectionException"))
        assert _COLLECTION_ID.match(coll_id), f"collection id has an unexpected shape: {coll_id!r}"
        assert re.match(r"^arn:aws[a-z-]*:route53:::cidrcollection/" + re.escape(coll_id) + "$", coll["Arn"]), (
            f"collection ARN has an unexpected shape: {coll['Arn']!r}"
        )
        own[coll_id] = name

    # A listing read moments after the creates converges; poll it until all three are present.
    deadline = time.monotonic() + 60
    while True:
        whole = {c["Id"]: c for p in _pages(r53) for c in p["CidrCollections"] if c["Id"] in own}
        if set(whole) == set(own) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(whole) == set(own), f"{len(set(own) - set(whole))} of 3 created collections missing from the unpaged read"

    paged = _pages(r53, MaxResults="1")
    sizes = sorted({len(p["CidrCollections"]) for p in paged})
    assert set(sizes) <= {0, 1}, f"a page at MaxResults 1 held {sizes!r} collections"
    assert len(paged) >= 3, f"three created collections fit in {len(paged)} one-result page(s)"
    assert all(p.get("NextToken") for p in paged[:-1]), "a page before the last carried no NextToken"
    seen = [c for p in paged for c in p["CidrCollections"] if c["Id"] in own]
    ids = [c["Id"] for c in seen]
    assert sorted(ids) == sorted(own), (
        f"one-result pages returned created collections {len(ids)} time(s), {len(set(ids))} distinct, for 3 created"
    )
    for c in seen:
        expected = (own[c["Id"]], whole[c["Id"]]["Version"], whole[c["Id"]]["Arn"])
        assert (c["Name"], c["Version"], c["Arn"]) == expected, (
            f"a paged entry read (name, version) {(c['Name'], c['Version'])!r}, the unpaged read "
            f"{expected[:2]!r}"
        )
        assert c["Version"] == 1, f"a new collection listed at version {c['Version']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
