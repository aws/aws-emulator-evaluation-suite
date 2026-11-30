"""list-event-buses-next-token-of-2049-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-event-buses-next-token-of-2049-characters-rejected"
GROUP = "pagination"
SERVICES = ["events"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _walk_one_per_page(ev, prefix: str) -> list[str]:
    """Every bus name under ``prefix``, read one bus per page by following each NextToken."""
    names: list[str] = []
    kwargs = {"NamePrefix": prefix, "Limit": 1}
    for _ in range(10):
        page = ev.list_event_buses(**kwargs)
        assert len(page["EventBuses"]) <= 1, (
            f"Limit=1 returned {len(page['EventBuses'])} buses on one page"
        )
        names.extend(b["Name"] for b in page["EventBuses"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"ten one-bus pages still ended in a NextToken; names so far {names!r}")


def _paged_names_once_complete(ev, prefix: str, own: set[str]) -> list[str]:
    """The paged names once they hold every bus in ``own``, or the last read after 60 s."""
    deadline = time.monotonic() + 60
    while True:
        names = _walk_one_per_page(ev, prefix)
        if sorted(names) == sorted(own) or time.monotonic() > deadline:
            return names
        time.sleep(3)  # a new bus may reach the listing after its create returns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListEventBuses follows its own one-bus pages to every bus under a prefix, refuses a NextToken
    longer than 2048 characters on length, and refuses a 2048-character forged token as invalid.
    """
    ev = ctx.client("events")
    prefix = ctx.unique_name("sim2real-pages-")
    own = {f"{prefix}-a", f"{prefix}-b"}
    for name in sorted(own):
        ev.create_event_bus(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_teardown(lambda n=name: ev.delete_event_bus(Name=n),
                                 "ResourceNotFoundException"))

    seen = _paged_names_once_complete(ev, prefix, own)
    assert sorted(seen) == sorted(own), (
        f"paging with Limit=1 under the prefix returned {seen!r}, expected each of {sorted(own)!r} once"
    )

    forged = "N" * 2048
    got = _refusal(lambda: ev.list_event_buses(NamePrefix=prefix, NextToken=forged))
    assert got == ("ValidationException", "Parameter NextToken is not valid."), (
        f"a forged NextToken of exactly 2048 characters was answered with {got!r}"
    )

    too_long = forged + "N"
    got = _refusal(lambda: ev.list_event_buses(NamePrefix=prefix, NextToken=too_long))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'nextToken' failed to satisfy "
        "constraint: Member must have length less than or equal to 2048",
    ), f"a 2049-character NextToken was answered with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
