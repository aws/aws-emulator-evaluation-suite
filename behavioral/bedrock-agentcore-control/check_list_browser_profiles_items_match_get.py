"""list-browser-profiles-items-match-get."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browser-profiles-items-match-get"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_FIELDS = (
    "createdAt", "description", "lastSavedAt", "lastSavedBrowserId", "lastSavedBrowserSessionId",
    "lastUpdatedAt", "name", "profileArn", "profileId", "status",
)


def _profile_name(ctx, stem):
    """A BrowserProfileName: a letter, then letters, digits and underscores only."""
    return ctx.unique_name(stem).replace("-", "_")[:48]


def _profile_status(acc, profile_id):
    try:
        return acc.get_browser_profile(profileId=profile_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_profile(acc, profile_id):
    """Delete the profile and wait until it reads DELETED or is gone."""
    try:
        acc.delete_browser_profile(profileId=profile_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while _profile_status(acc, profile_id) not in (None, "DELETED"):
        if time.monotonic() > deadline:
            raise AssertionError(f"browser profile {profile_id} still present after 45s")
        time.sleep(2)


def _listed(acc, **filters):
    """Every profile ListBrowserProfiles returns under ``filters``, followed page by page, by id."""
    found, token = {}, None
    for _ in range(50):
        kwargs = dict(filters, maxResults=10)
        if token:
            kwargs["nextToken"] = token
        page = acc.list_browser_profiles(**kwargs)
        for item in page["profileSummaries"]:
            found[item["profileId"]] = item
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListBrowserProfiles kept returning a nextToken after 50 pages")


def _converged(read, done, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListBrowserProfiles item, filtered by name or not, carries the same timestamps, last-saved
    fields, name, description, ARN, id and status as GetBrowserProfile for that profile.
    """
    acc = ctx.client("bedrock-agentcore-control")

    described_name = _profile_name(ctx, "sim2real_bpdesc")
    described = acc.create_browser_profile(
        name=described_name, description="checkout flow cookies",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda pid=described["profileId"]: _drop_profile(acc, pid))
    bare_name = _profile_name(ctx, "sim2real_bpbare")
    bare = acc.create_browser_profile(name=bare_name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda pid=bare["profileId"]: _drop_profile(acc, pid))

    for created, requested in ((described, described_name), (bare, bare_name)):
        pid = created["profileId"]
        full = _converged(lambda pid=pid: acc.get_browser_profile(profileId=pid),
                          lambda r: r["status"] == "READY", f"profile {pid} READY")
        for field in ("createdAt", "lastUpdatedAt"):
            assert full.get(field), f"GetBrowserProfile for {pid} carries no {field}"
        assert full["name"] == requested, (
            f"GetBrowserProfile name {full['name']!r} differs from the requested {requested!r}"
        )
        assert full["profileArn"] == created["profileArn"], (
            f"GetBrowserProfile ARN {full['profileArn']!r} differs from the create's {created['profileArn']!r}"
        )
        by_name = _converged(lambda n=full["name"]: _listed(acc, name=n), lambda f: pid in f,
                             f"profile {pid} listed by name")
        assert list(by_name) == [pid], (
            f"filtering by the profile's own name listed {len(by_name)} profile(s), expected only it"
        )
        everything = _converged(lambda: _listed(acc), lambda f: pid in f, f"profile {pid} listed")
        for item in (by_name[pid], everything[pid]):
            for field in _FIELDS:
                assert item.get(field) == full.get(field), (
                    f"profile {pid}: list item {field}={item.get(field)!r} "
                    f"but GetBrowserProfile {field}={full.get(field)!r}"
                )
        expected_description = "checkout flow cookies" if created is described else None
        assert full.get("description") == expected_description, (
            f"profile {pid} description is {full.get('description')!r}, expected {expected_description!r}"
        )
        assert full.get("lastSavedAt") is None, (
            f"a profile no session saved to reports lastSavedAt {full.get('lastSavedAt')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
