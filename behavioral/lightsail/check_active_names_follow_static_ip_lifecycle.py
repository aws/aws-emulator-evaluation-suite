"""active-names-follow-static-ip-lifecycle."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "active-names-follow-static-ip-lifecycle"
GROUP = "active-names"
SERVICES = ["lightsail"]


def _active_names(ls) -> list[str]:
    names: list[str] = []
    page: dict = {}
    while True:
        answer = ls.get_active_names(**page)
        names += answer.get("activeNames", [])
        if not answer.get("nextPageToken"):
            return names
        page = {"pageToken": answer["nextPageToken"]}


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s")
        time.sleep(2)


def _release(ls, name: str) -> None:
    try:
        ls.release_static_ip(staticIpName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetActiveNames lists a static IP's name while it is allocated; once released, reading that
    static IP is refused as not found, its name drops from the listing, and a second static IP
    allocated beside it stays listed, each name at most once.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetActiveNames.html
    """
    ls = ctx.client("lightsail")
    first = ctx.unique_name("sim2real-lsname-")
    second = ctx.unique_name("sim2real-lsname-")

    ls.allocate_static_ip(staticIpName=first)
    ctx.on_cleanup(lambda n=first: _release(ls, n))
    ls.allocate_static_ip(staticIpName=second)
    ctx.on_cleanup(lambda n=second: _release(ls, n))

    _poll(lambda: _active_names(ls), lambda names: first in names and second in names, 120.0,
          "both static IP names listed by GetActiveNames")

    ls.release_static_ip(staticIpName=first)
    try:
        ls.get_static_ip(staticIpName=first)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        raise AssertionError("the released static IP is still readable")
    assert code == "NotFoundException", f"reading the released static IP gave code {code!r}"
    assert message.replace(first, "<name>") == "The StaticIp does not exist: <name>", (
        f"reading the released static IP gave message {message!r}"
    )

    names = _poll(lambda: _active_names(ls), lambda names: first not in names, 120.0,
                  "the released name dropped from GetActiveNames")
    assert second in names, "the static IP still allocated is missing from GetActiveNames"
    duplicates = sorted({n for n in names if names.count(n) > 1 and n in (first, second)})
    assert duplicates == [], f"GetActiveNames lists {duplicates!r} more than once"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
