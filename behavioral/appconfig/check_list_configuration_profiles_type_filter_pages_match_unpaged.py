"""list-configuration-profiles-type-filter-pages-match-unpaged."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-profiles-type-filter-pages-match-unpaged"
GROUP = "pagination"
SERVICES = ["appconfig"]

_LABEL = {"sim2real": "appconfig-profile-paging"}
_FLAGS_TYPE = "AWS.AppConfig.FeatureFlags"
_FREEFORM_TYPE = "AWS.Freeform"
_PAGE_CAP = 10  # five profiles at one per page end within six pages
_ID = re.compile(r"[a-z0-9]{4,7}")


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or reports one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(ac, app_id: str, page_size: int, **filters) -> tuple[list[dict], list[int]]:
    """Every summary reached by following NextToken at ``page_size``, plus each page's length."""
    items: list[dict] = []
    sizes: list[int] = []
    token = None
    for _ in range(_PAGE_CAP):
        kwargs = {"ApplicationId": app_id, "MaxResults": page_size, **filters}
        if token:
            kwargs["NextToken"] = token
        page = ac.list_configuration_profiles(**kwargs)
        batch = page.get("Items", [])
        sizes.append(len(batch))
        items.extend(batch)
        token = page.get("NextToken")
        if not token:
            return items, sizes
    raise AssertionError(f"still paging after {_PAGE_CAP} pages; sizes so far {sizes!r}")


def _all(ac, app_id: str, **filters) -> list[dict]:
    """The listing with no page size, following any token the service returns."""
    pages = ac.get_paginator("list_configuration_profiles").paginate(ApplicationId=app_id, **filters)
    return [item for page in pages for item in page.get("Items", [])]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConfigurationProfiles with a Type filter pages through only that type, one item per page,
    and both the filtered and unfiltered page walks equal their unpaged listings with no repeats.

    Reference: https://docs.aws.amazon.com/appconfig/2019-10-09/APIReference/API_ListConfigurationProfiles.html
    """
    ac = ctx.client("appconfig")
    gone = "ResourceNotFoundException"

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-cppage-app-"), Tags=_LABEL)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id), gone))
    assert _ID.fullmatch(app_id), f"application id {app_id!r} is not 4-7 lowercase letters or digits"

    by_type: dict[str, set[str]] = {_FLAGS_TYPE: set(), _FREEFORM_TYPE: set()}
    for kind, count in ((_FLAGS_TYPE, 3), (_FREEFORM_TYPE, 2)):
        for n in range(count):
            made = ac.create_configuration_profile(
                ApplicationId=app_id,
                Name=ctx.unique_name(f"sim2real-cppage-{kind.split('.')[-1].lower()}{n}-"),
                LocationUri="hosted",
                Type=kind,
                Tags=_LABEL,
            )
            pid = made["Id"]
            ctx.on_cleanup(
                _teardown(
                    lambda p=pid: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=p),
                    gone,
                )
            )
            assert _ID.fullmatch(pid), f"profile id {pid!r} is not 4-7 lowercase letters or digits"
            assert made["Type"] == kind, f"profile created as {kind!r} reports Type {made['Type']!r}"
            by_type[kind].add(pid)
    everything = by_type[_FLAGS_TYPE] | by_type[_FREEFORM_TYPE]
    assert len(everything) == 5, f"five creates returned {len(everything)} distinct profile ids"

    deadline = time.monotonic() + 60
    unpaged = _all(ac, app_id)
    while {p["Id"] for p in unpaged} != everything and time.monotonic() < deadline:
        time.sleep(2)
        unpaged = _all(ac, app_id)
    unpaged_ids = sorted(p["Id"] for p in unpaged)
    assert unpaged_ids == sorted(everything), (
        f"unpaged listing holds {unpaged_ids!r}, expected the five created {sorted(everything)!r}"
    )

    flags_unpaged = sorted(p["Id"] for p in _all(ac, app_id, Type=_FLAGS_TYPE))
    assert flags_unpaged == sorted(by_type[_FLAGS_TYPE]), (
        f"Type={_FLAGS_TYPE} unpaged returned {flags_unpaged!r}, expected {sorted(by_type[_FLAGS_TYPE])!r}"
    )

    flag_items, flag_sizes = _pages(ac, app_id, 1, Type=_FLAGS_TYPE)
    flag_ids = [p["Id"] for p in flag_items]
    assert all(size <= 1 for size in flag_sizes), f"MaxResults=1 with Type filter gave sizes {flag_sizes!r}"
    assert len(flag_ids) == len(set(flag_ids)), f"filtered paging repeated a profile: {flag_ids!r}"
    assert sorted(flag_ids) == flags_unpaged, (
        f"filtered pages {sorted(flag_ids)!r} differ from the filtered unpaged listing {flags_unpaged!r}"
    )
    wrong_type = sorted({p["Type"] for p in flag_items} - {_FLAGS_TYPE})
    assert wrong_type == [], f"Type={_FLAGS_TYPE} pages included profiles of type {wrong_type!r}"

    all_items, all_sizes = _pages(ac, app_id, 2)
    all_ids = [p["Id"] for p in all_items]
    assert all(size <= 2 for size in all_sizes), f"MaxResults=2 gave page sizes {all_sizes!r}"
    assert len(all_ids) == len(set(all_ids)), f"unfiltered paging repeated a profile: {all_ids!r}"
    assert sorted(all_ids) == unpaged_ids, (
        f"pages of two {sorted(all_ids)!r} differ from the unpaged listing {unpaged_ids!r}"
    )
    expected = {pid: kind for kind, ids in by_type.items() for pid in ids}
    listed = {p["Id"]: p["Type"] for p in all_items}
    assert listed == expected, f"paged summaries report types {listed!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
