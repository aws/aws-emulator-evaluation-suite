"""list-log-patterns-next-token-pages-every-pattern-once."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-log-patterns-next-token-pages-every-pattern-once"
GROUP = "log-patterns"
SERVICES = ["application-insights"]

_PAGED_SET = "sim2real-paged"
_OTHER_SET = "sim2real-other"
_PAGED_PATTERNS = {"disk-full": "No space left", "oom": "OutOfMemory", "refused": "refused"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; a failed delete raises unless it is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_application(ai, group: str) -> None:
    """Delete the application and wait until it no longer describes, so its group can go."""
    try:
        ai.delete_application(ResourceGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            ai.describe_application(ResourceGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"application for {group!r} still described 40 s after its delete")


def _pages(call, items_key: str, max_pages: int) -> list[list]:
    """Every page ``call(**kwargs)`` returns with MaxResults=1, following NextToken to the end."""
    pages: list[list] = []
    token = None
    while len(pages) < max_pages:
        page = call(MaxResults=1, **({"NextToken": token} if token else {}))
        pages.append(page[items_key])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"{items_key} still returned a NextToken after {max_pages} pages")


def _application_count(ai) -> int:
    """How many applications ListApplications returns at its default page size."""
    count, token = 0, None
    while True:
        page = ai.list_applications(**({"NextToken": token} if token else {}))
        count += len(page["ApplicationInfoList"])
        token = page.get("NextToken")
        if not token:
            return count


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """With MaxResults=1, following NextToken returns each log pattern of a set once, a pattern
    set's name once per pattern it holds, and the new application once, one item per page."""
    rg = ctx.client("resource-groups")
    ai = ctx.client("application-insights")
    group = ctx.unique_name("sim2real-ai-paging-")

    rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "TAG_FILTERS_1_0",
            "Query": json.dumps(
                {
                    "ResourceTypeFilters": ["AWS::AllSupported"],
                    "TagFilters": [{"Key": group, "Values": ["paged"]}],
                }
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda g=group: rg.delete_group(GroupName=g), "NotFoundException"))

    ai.create_application(ResourceGroupName=group, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda g=group: _drop_application(ai, g))

    wanted = dict(_PAGED_PATTERNS)
    created = [(_PAGED_SET, name, regex) for name, regex in wanted.items()]
    created.append((_OTHER_SET, "throttled", "Throttling"))
    for rank, (pattern_set, name, regex) in enumerate(created, start=1):
        ai.create_log_pattern(
            ResourceGroupName=group,
            PatternSetName=pattern_set,
            PatternName=name,
            Pattern=regex,
            Rank=rank * 100,
        )
        ctx.on_cleanup(
            _teardown(
                lambda g=group, s=pattern_set, n=name: ai.delete_log_pattern(
                    ResourceGroupName=g, PatternSetName=s, PatternName=n
                ),
                "ResourceNotFoundException",
            )
        )

    # The new patterns may take a moment to list; wait until an unpaged read holds all of them.
    deadline = time.monotonic() + 30
    while True:
        listed = {
            p["PatternName"]
            for p in ai.list_log_patterns(ResourceGroupName=group, PatternSetName=_PAGED_SET)[
                "LogPatterns"
            ]
        }
        if listed == set(wanted):
            break
        assert time.monotonic() < deadline, f"the set listed {sorted(listed)!r} after its creates"
        time.sleep(1)

    pattern_pages = _pages(
        lambda **kw: ai.list_log_patterns(ResourceGroupName=group, PatternSetName=_PAGED_SET, **kw),
        "LogPatterns",
        len(wanted) + 2,
    )
    sizes = [len(p) for p in pattern_pages]
    assert all(n <= 1 for n in sizes), f"MaxResults=1 returned pages of sizes {sizes!r}"
    seen = [(p["PatternName"], p["Pattern"]) for page in pattern_pages for p in page]
    assert sorted(seen) == sorted(wanted.items()), (
        f"paging the set returned {seen!r}, expected each of {sorted(wanted.items())!r} once"
    )
    assert all(p["PatternSetName"] == _PAGED_SET for page in pattern_pages for p in page), (
        f"a page held a pattern from another set: {pattern_pages!r}"
    )

    set_pages = _pages(
        lambda **kw: ai.list_log_pattern_sets(ResourceGroupName=group, **kw),
        "LogPatternSets",
        len(created) + 2,
    )
    set_sizes = [len(p) for p in set_pages]
    assert all(n <= 1 for n in set_sizes), f"MaxResults=1 returned set pages of sizes {set_sizes!r}"
    paged_names = sorted(s for page in set_pages for s in page)
    expected_names = sorted(pattern_set for pattern_set, _, _ in created)
    assert paged_names == expected_names, (
        f"paging the pattern sets returned {set_pages!r}, expected one page per pattern of each set"
    )
    whole = ai.list_log_pattern_sets(ResourceGroupName=group)
    assert sorted(whole["LogPatternSets"]) == sorted([_PAGED_SET, _OTHER_SET]), (
        f"an unpaged ListLogPatternSets returned {whole['LogPatternSets']!r}"
    )

    # A new application may take a moment to list; re-page until it shows, within a bound.
    deadline = time.monotonic() + 90
    while True:
        app_pages = _pages(
            lambda **kw: ai.list_applications(**kw), "ApplicationInfoList", _application_count(ai) + 5
        )
        own = [a for page in app_pages for a in page if a["ResourceGroupName"] == group]
        if own or time.monotonic() > deadline:
            break
        time.sleep(2)
    app_sizes = [len(p) for p in app_pages]
    assert all(n <= 1 for n in app_sizes), f"MaxResults=1 returned application pages {app_sizes!r}"
    assert len(own) == 1, f"paging ListApplications returned the new application {len(own)} times"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
