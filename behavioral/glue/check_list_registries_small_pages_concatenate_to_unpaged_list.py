"""list-registries-small-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-registries-small-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["glue"]


def _drop_registry(glue, name: str):
    """Delete the registry, then read until it is gone: the delete finishes in the background."""

    def undo() -> None:
        try:
            glue.delete_registry(RegistryId={"RegistryName": name})
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        deadline = time.monotonic() + 60
        while True:
            try:
                glue.get_registry(RegistryId={"RegistryName": name})
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "EntityNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"registry {name!r} still readable 60 s after DeleteRegistry")
            time.sleep(2)

    return undo


def _walk(glue, page_size):
    """Every page of ListRegistries; ``page_size`` None sends no MaxResults."""
    pages, token = [], None
    for _ in range(500):
        kwargs = {}
        if page_size:
            kwargs["MaxResults"] = page_size
        if token:
            kwargs["NextToken"] = token
        page = glue.list_registries(**kwargs)
        pages.append([r["RegistryName"] for r in page.get("Registries", [])])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListRegistries still returned a NextToken after 500 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListRegistries walked one registry per page yields every created registry exactly once,
    matching the default-page walk, so a client paging slowly neither skips nor repeats one.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-schema-registry-api.html
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-reg-page-")
    own = [f"{base}-{i}" for i in range(3)]
    for name in own:
        glue.create_registry(
            RegistryName=name, Description="paging probe", Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(_drop_registry(glue, name))

    deadline = time.monotonic() + 60
    while True:
        unpaged = [n for page in _walk(glue, None) for n in page]
        if set(own) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            missing = sorted(set(own) - set(unpaged))
            raise AssertionError(f"{len(missing)} created registries never appeared in ListRegistries")
        time.sleep(2)

    pages = _walk(glue, 1)
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned pages of sizes {oversized!r}"
    paged = [n for page in pages for n in page]
    repeated = sorted({n for n in paged if paged.count(n) > 1})
    assert not repeated, f"{len(repeated)} registries appeared on more than one page: {repeated!r}"

    paged_own = [n for n in paged if n in own]
    assert sorted(paged_own) == sorted(own), (
        f"the one-per-page walk yielded {sorted(paged_own)!r} of the created {sorted(own)!r}"
    )
    prefix = f"{base}-"
    paged_mine = sorted(n for n in paged if n.startswith(prefix))
    unpaged_mine = sorted(n for n in unpaged if n.startswith(prefix))
    assert paged_mine == unpaged_mine, (
        f"the one-per-page walk yielded {paged_mine!r}, the default-page walk {unpaged_mine!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
