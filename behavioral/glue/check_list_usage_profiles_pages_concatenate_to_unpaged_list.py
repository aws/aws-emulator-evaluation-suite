"""list-usage-profiles-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-usage-profiles-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["glue"]

_PROFILE_COUNT = 3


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


def _walk(glue, page_size: int | None, own: list[str]) -> list[tuple[list[str], bool]]:
    """ListUsageProfiles pages as (names, token issued), until every profile in ``own`` has
    been listed or no token is issued; a token whose page lists nothing new fails the walk.
    """
    pages: list[tuple[list[str], bool]] = []
    seen: set[str] = set()
    kwargs: dict = {}
    if page_size is not None:
        kwargs["MaxResults"] = page_size
    while True:
        resp = glue.list_usage_profiles(**kwargs)
        names = [p["Name"] for p in resp["Profiles"]]
        token = resp.get("NextToken")
        pages.append((names, bool(token)))
        fresh = set(names) - seen
        seen |= fresh
        if not token or set(own) <= seen:
            return pages
        assert fresh, (
            f"page {len(pages)} issued a token but listed no profile not already seen: {names!r}"
        )
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListUsageProfiles paged one profile at a time returns each profile created here exactly
    once, in the same relative order as the list read with the default page size.
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-pgup-")
    config = {"JobConfiguration": {"timeout": {"DefaultValue": "30", "MinValue": "5",
                                               "MaxValue": "90"}}}
    own = []
    for i in range(_PROFILE_COUNT):
        name = f"{base}-{i}"
        glue.create_usage_profile(Name=name, Configuration=config,
                                  Description="paging subject", Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_usage_profile(Name=n),
                                 "EntityNotFoundException"))
        own.append(name)

    unpaged = [n for names, _ in _walk(glue, None, own) for n in names if n in own]
    assert sorted(unpaged) == sorted(own), (
        f"the default-size listing held {sorted(unpaged)!r} of the profiles created, "
        f"expected {sorted(own)!r}"
    )

    pages = _walk(glue, 1, own)
    oversized = [names for names, _ in pages if len(names) > 1]
    assert oversized == [], f"pages larger than MaxResults=1 came back: {oversized!r}"
    own_pages = [names for names, _ in pages if any(n in own for n in names)]
    assert len(pages) >= _PROFILE_COUNT and len(own_pages) == _PROFILE_COUNT, (
        f"MaxResults=1 over {_PROFILE_COUNT} created profiles gave {len(pages)} pages, "
        f"{len(own_pages)} of them holding a created profile"
    )
    paged = [n for names in own_pages for n in names]
    assert len(paged) == len(set(paged)), f"a created profile appeared on two pages: {paged!r}"
    assert paged == unpaged, (
        f"one-per-page listing gave the created profiles as {paged!r}, "
        f"the default-size listing as {unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
