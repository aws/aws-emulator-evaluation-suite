"""list-connection-types-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-connection-types-pages-concatenate-to-unpaged-list"
GROUP = "connection"
SERVICES = ["glue"]

_PAGE = 7


def _guard(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _walk(glue, **kwargs) -> list[list[str]]:
    """The ConnectionType names of every page, in order, following NextToken to the end."""
    pages, token = [], None
    for _ in range(60):
        answer = glue.list_connection_types(**kwargs, **({"NextToken": token} if token else {}))
        pages.append([c["ConnectionType"] for c in answer["ConnectionTypes"]])
        token = answer.get("NextToken")
        if not token:
            return pages
    raise AssertionError("ListConnectionTypes kept returning NextToken after 60 pages")


def _register(glue, name: str, purpose: str) -> None:
    glue.register_connection_type(
        ConnectionType=name,
        IntegrationType="REST",
        Description=purpose,
        ConnectionProperties={
            "Url": {"Name": "Url", "Required": True, "PropertyType": "USER_INPUT",
                    "PropertyLocation": "HEADER"},
        },
        ConnectorAuthenticationConfiguration={
            "AuthenticationTypes": ["BASIC"],
            "BasicAuthenticationProperties": {
                "Username": {"Name": "Username", "Required": True, "PropertyType": "SECRET",
                             "PropertyLocation": "HEADER"},
                "Password": {"Name": "Password", "Required": True, "PropertyType": "SECRET",
                             "PropertyLocation": "HEADER"},
            },
        },
        RestConfiguration={},
        Tags={"sim2real": CHECK},
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConnectionTypes paged with a small MaxResults returns several full pages whose
    concatenation equals the unpaged listing, each type once and each registered type included.
    """
    glue = ctx.client("glue")

    own = []
    for purpose in ("inventory feed", "billing feed", "audit feed"):
        name = "REST-" + ctx.unique_name("SIM2REAL-PAGED-").upper().replace("_", "-")
        _register(glue, name, purpose)
        ctx.on_cleanup(_guard(
            lambda n=name: glue.delete_connection_type(ConnectionType=n), "EntityNotFoundException"
        ))
        own.append(name)

    paged = _walk(glue, MaxResults=_PAGE)
    assert len(paged) > 1, f"MaxResults={_PAGE} returned {len(paged)} page, expected several"
    sizes = [len(p) for p in paged]
    assert all(n == _PAGE for n in sizes[:-1]) and 0 < sizes[-1] <= _PAGE, (
        f"pages asked for {_PAGE} types held {sizes!r}; every page but the last should be full"
    )
    flat = [name for page in paged for name in page]
    repeated = sorted(n for n, k in Counter(flat).items() if k > 1)
    assert not repeated, f"paged listing returned these types more than once: {repeated!r}"
    paged_own = Counter(n for n in flat if n in own)
    assert paged_own == Counter(own), f"paged listing held the custom types {dict(paged_own)!r}"

    unpaged = [name for page in _walk(glue) for name in page]
    only_paged = sorted((Counter(flat) - Counter(unpaged)).elements())
    only_unpaged = sorted((Counter(unpaged) - Counter(flat)).elements())
    assert not only_paged and not only_unpaged, (
        f"paged and unpaged listings differ: {len(flat)} vs {len(unpaged)} types, only paged "
        f"{only_paged!r}, only unpaged {only_unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
