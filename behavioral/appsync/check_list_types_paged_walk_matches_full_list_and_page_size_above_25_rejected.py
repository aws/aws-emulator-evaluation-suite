"""list-types-paged-walk-matches-full-list-and-page-size-above-25-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-types-paged-walk-matches-full-list-and-page-size-above-25-rejected"
GROUP = "pagination"
SERVICES = ["appsync"]

_OWN_TYPES = {"Query", "Harbor", "Lighthouse", "Ferry"}

_SDL = """
type Query {
  harbor: Harbor
}

type Harbor {
  code: ID!
  lighthouse: Lighthouse
}

type Lighthouse {
  height: Int
}

type Ferry {
  route: String
}
"""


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails, naming the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _all_pages(appsync, api_id: str, size: int | None) -> list[list[dict]]:
    """ListTypes in SDL form, page after page, until nextToken is absent."""
    collected: list[list[dict]] = []
    token = None
    while len(collected) < 50:
        req = {"apiId": api_id, "format": "SDL"}
        if size is not None:
            req["maxResults"] = size
        if token:
            req["nextToken"] = token
        resp = appsync.list_types(**req)
        collected.append(resp["types"])
        token = resp.get("nextToken")
        if not token:
            return collected
    raise AssertionError(f"ListTypes kept paging past {len(collected)} pages")


def _schema_ready(appsync, api_id: str) -> None:
    """Poll the schema build to a terminal status and require SUCCESS."""
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            assert status["status"] == "SUCCESS", (
                f"schema build ended {status['status']!r}: {status.get('details')!r}"
            )
            return
        assert time.monotonic() < deadline, f"schema build still {status['status']!r} after 120s"
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTypes walked one type per page returns each schema type once and matches the unpaged
    records; maxResults=25 is accepted while 26 is refused with BadRequestException.
    """
    appsync = ctx.client("appsync")
    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-typepages-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)

    full = [t for page in _all_pages(appsync, api_id, None) for t in page]
    by_name = {t["name"]: t for t in full}
    assert len(by_name) == len(full), f"the unpaged list repeats a type: {sorted(t['name'] for t in full)!r}"
    assert _OWN_TYPES <= set(by_name), (
        f"the unpaged list names {sorted(by_name)!r}, missing {sorted(_OWN_TYPES - set(by_name))!r}"
    )

    walk = _all_pages(appsync, api_id, 1)
    assert all(len(page) <= 1 for page in walk), (
        f"maxResults=1 gave page sizes {[len(page) for page in walk]!r}"
    )
    names = [t["name"] for page in walk for t in page]
    assert len(names) == len(set(names)), f"a type came back on two pages: {names!r}"
    assert set(names) == set(by_name), (
        f"the one-per-page walk named {sorted(names)!r}, the unpaged list {sorted(by_name)!r}"
    )
    for page in walk:
        for t in page:
            assert t == by_name[t["name"]], (
                f"type {t['name']!r} on its page differs from the unpaged record: {t!r}"
            )

    widest = [t for page in _all_pages(appsync, api_id, 25) for t in page]
    assert sorted(t["name"] for t in widest) == sorted(by_name), (
        f"maxResults=25 listed {sorted(t['name'] for t in widest)!r}, expected {sorted(by_name)!r}"
    )

    got = _refusal(lambda: appsync.list_types(apiId=api_id, format="SDL", maxResults=26))
    assert got == (
        "BadRequestException",
        "maxResults must be greater than 0 and less than or equal to 25.",
    ), f"maxResults=26 was refused as {got!r}"

    # The refused read changed nothing: the types are still all listed.
    after = [t["name"] for page in _all_pages(appsync, api_id, None) for t in page]
    assert sorted(after) == sorted(by_name), (
        f"after the refused call the list names {sorted(after)!r}, expected {sorted(by_name)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
