"""list-log-groups-limit-outside-range-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-log-groups-limit-outside-range-rejected"
GROUP = "pagination"
SERVICES = ["logs"]


def _refusal(call):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _names(page):
    return [g["logGroupName"] for g in page["logGroups"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLogGroups honours a limit of 1 to 1000: limit 1 caps every page at one group and the pages
    together list both groups, limit 1000 lists both, while limit 0 and 1001 are refused.
    """
    logs = ctx.client("logs")
    # The SDK checks the lower bound locally; the raw client lets the service judge both bounds.
    raw = ctx.client("logs", config=Config(parameter_validation=False, retries={"max_attempts": 1}))

    stem = ctx.unique_name("sim2real-lg-")
    own = sorted([f"{stem}-one", f"{stem}-two"])
    for name in own:
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(lambda n=name: _drop_group(logs, n))

    _await_listed(logs, stem, own)

    paged: list = []
    for attempt in range(6):
        paged = _page_by_one(logs, stem)
        if sorted(paged) == own:
            break
        # A paged read of groups created moments ago can lag the unpaged one.
        time.sleep(min(2 ** attempt, 15))
    assert sorted(paged) == own, f"limit=1 pages held {sorted(paged)!r}, expected the own groups {own!r}"

    below = _refusal(lambda: raw.list_log_groups(logGroupNamePattern=stem, limit=0))
    assert below == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'limit' failed to satisfy constraint: "
        "Member must have value greater than or equal to 1",
    ), f"limit=0 answered {below!r}"

    above = _refusal(lambda: raw.list_log_groups(logGroupNamePattern=stem, limit=1001))
    assert above == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'limit' failed to satisfy constraint: "
        "Member must have value less than or equal to 1000",
    ), f"limit=1001 answered {above!r}"

    again = logs.list_log_groups(logGroupNamePattern=stem, limit=1000)
    assert sorted(_names(again)) == own, (
        f"after the refusals limit=1000 returned {sorted(_names(again))!r}, expected {own!r}"
    )


def _await_listed(logs, stem: str, own: list) -> None:
    """Poll the limit=1000 listing until it holds exactly the own groups; new groups list late."""
    seen: list = []
    for attempt in range(10):
        page = logs.list_log_groups(logGroupNamePattern=stem, limit=1000)
        seen = sorted(_names(page))
        if seen == own:
            return
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"limit=1000 listed {seen!r}, never both own groups {own!r}")


def _page_by_one(logs, stem: str) -> list:
    """Every group name the limit=1 pages hold; each page holds at most one group."""
    names: list = []
    kwargs = {"logGroupNamePattern": stem, "limit": 1}
    for _ in range(30):
        page = logs.list_log_groups(**kwargs)
        assert len(page["logGroups"]) <= 1, f"a limit=1 page held {_names(page)!r}"
        names.extend(_names(page))
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError(f"limit=1 paging did not end within 30 pages; it had listed {names!r}")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
