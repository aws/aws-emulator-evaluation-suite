"""list-services-last-page-carries-no-next-token."""
from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "list-services-last-page-carries-no-next-token"
GROUP = "list"
SERVICES = ["uxc"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListServices returns no nextToken on the page that ends the catalog: a page holding all of it,
    a page sized exactly to it, and the one-entry tail reached by following a token.
    """
    uxc = ctx.client("uxc")

    whole = uxc.list_services(maxResults=1000)
    catalog = whole["services"]
    assert len(catalog) >= 2, f"expected a catalog of at least 2 identifiers, got {catalog!r}"
    assert len(catalog) < 1000, f"catalog of {len(catalog)} does not fit one 1000-entry page"
    assert whole.get("nextToken") is None, (
        f"a page holding all {len(catalog)} identifiers still carried nextToken of "
        f"length {len(whole.get('nextToken') or '')}"
    )
    size = len(catalog)

    exact = uxc.list_services(maxResults=size)
    assert sorted(exact["services"]) == sorted(catalog), (
        f"maxResults={size} returned {len(exact['services'])} identifiers, "
        f"differing from the full catalog by {sorted(set(exact['services']) ^ set(catalog))!r}"
    )
    assert exact.get("nextToken") is None, (
        f"a page sized exactly to the {size}-entry catalog carried a nextToken"
    )

    head = uxc.list_services(maxResults=size - 1)
    token = head.get("nextToken")
    assert len(head["services"]) == size - 1, (
        f"maxResults={size - 1} returned {len(head['services'])} identifiers"
    )
    assert isinstance(token, str), (
        f"a page one short of the catalog must carry a nextToken, got {token!r}"
    )
    assert 32 <= len(token) <= 512 and re.fullmatch(r"[-A-Za-z0-9+/_]+=*", token), (
        f"nextToken of length {len(token)} is outside 32..512 or off the token pattern"
    )

    tail = uxc.list_services(maxResults=size - 1, nextToken=token)
    leftover = set(catalog) - set(head["services"])
    assert tail["services"] == sorted(leftover), (
        f"the page after the token held {tail['services']!r}, expected the one remaining "
        f"identifier {sorted(leftover)!r}"
    )
    assert tail.get("nextToken") is None, (
        "the page that delivered the last identifier still carried a nextToken"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
