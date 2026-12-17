"""list-registries-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-registries-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["glue"]

_MAX_PAGES = 50


def _remove_registry(glue, name: str) -> None:
    """Delete the registry and wait until a read reports it gone; other failures raise."""
    try:
        glue.delete_registry(RegistryId={"RegistryName": name})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFoundException":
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _one_item_pages(glue) -> tuple[dict, dict | None, list[str]]:
    """The first one-item ListRegistries page, the page its token continues to, and every name paged."""
    first = glue.list_registries(MaxResults=1)
    seen = [r["RegistryName"] for r in first["Registries"]]
    following = None
    token = first.get("NextToken")
    for _ in range(_MAX_PAGES):
        if not token:
            return first, following, seen
        page = glue.list_registries(MaxResults=1, NextToken=token)
        following = following or page
        seen.extend(r["RegistryName"] for r in page["Registries"])
        token = page.get("NextToken")
    raise AssertionError(f"ListRegistries at MaxResults=1 ran past {_MAX_PAGES} pages")


def _await_both_paged(glue, names: set[str]) -> tuple[dict, dict, list[str]]:
    """Poll until the one-item pages cover both created registries; a deadline raises."""
    deadline = time.monotonic() + 60
    while True:
        first, following, seen = _one_item_pages(glue)
        missing = names - set(seen)
        if not missing and following is not None:
            return first, following, seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"60 s after CreateRegistry the one-item pages still lacked {len(missing)} created registry(ies)"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListRegistries continues from a NextToken it issued and refuses one it never issued with
    InvalidInputException, rather than restarting or silently ending the listing.
    """
    glue = ctx.client("glue")
    names = []
    for _ in range(2):
        name = ctx.unique_name("sim2real-reg-token-")
        glue.create_registry(RegistryName=name, Tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=name: _remove_registry(glue, n))
        names.append(name)

    first, following, seen = _await_both_paged(glue, set(names))
    repeated = [n for n in names if seen.count(n) != 1]
    assert repeated == [], f"{len(repeated)} created registry(ies) did not appear exactly once in the one-item pages"
    assert len(following["Registries"]) == 1, (
        f"continuing from the issued token returned {len(following['Registries'])} registries, expected 1"
    )
    assert following["Registries"][0]["RegistryName"] != first["Registries"][0]["RegistryName"], (
        f"the issued token repeated the first page's registry {first['Registries'][0]['RegistryName']!r}"
    )
    issued = first["NextToken"]

    forged = base64.b64encode(f"{names[0]}|never-issued".encode()).decode()
    code, message = _refusal(lambda: glue.list_registries(MaxResults=1, NextToken=forged))
    assert (code, message) == (
        "InvalidInputException", f"The provided value for pagination token is invalid, NextToken: {forged}"
    ), (
        f"an unissued NextToken was refused with {(code, message)!r}"
    )

    again = glue.list_registries(MaxResults=1, NextToken=issued)
    assert [r["RegistryName"] for r in again["Registries"]] == [
        r["RegistryName"] for r in following["Registries"]
    ], f"the issued token no longer continued the listing after the refusal: {again['Registries']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
