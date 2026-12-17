"""list-profiles-item-agrees-with-get-profile."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-profiles-item-agrees-with-get-profile"
GROUP = "listing"
SERVICES = ["b2bi"]

_SHARED = ("businessName", "createdAt", "logGroupName", "logging", "modifiedAt", "name", "profileId")


def _summary(b2bi, profile_id: str):
    """The ListProfiles entry for ``profile_id`` across all pages, or None."""
    for page in b2bi.get_paginator("list_profiles").paginate():
        for item in page["profiles"]:
            if item["profileId"] == profile_id:
                return item
    return None


def _remove(b2bi, logs, profile_id: str, log_group: str) -> None:
    """Delete the profile, then the log group it logged to; a not-found means already gone."""
    for undo, gone in (
        (lambda: b2bi.delete_profile(profileId=profile_id), "ResourceNotFoundException"),
        (lambda: logs.delete_log_group(logGroupName=log_group), "ResourceNotFoundException"),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone:
                raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After an update, the ListProfiles entry for a logging profile carries the same name,
    business name, logging state, log group and timestamps as GetProfile reports for it."""
    b2bi = ctx.client("b2bi")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-b2bi-lp-")
    made = b2bi.create_profile(
        name=name,
        phone="+14155550123",
        email="trading@example.com",
        businessName="Example Supplies",
        logging="ENABLED",
        tags=[{"Key": "sim2real", "Value": "list-profiles-agree"}],
    )
    profile_id = made["profileId"]
    log_group = made.get("logGroupName") or ""
    ctx.on_cleanup(lambda: _remove(b2bi, logs, profile_id, log_group))
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", profile_id), f"profileId has shape {profile_id!r}"
    want_group = f"/aws/vendedlogs/b2bi/profile/{re.escape(profile_id)}"
    assert re.fullmatch(want_group, log_group), (
        f"a logging profile's logGroupName is {log_group!r}, not the per-profile vended log group"
    )

    changed = "Example Supplies West"
    b2bi.update_profile(profileId=profile_id, businessName=changed)
    detail = b2bi.get_profile(profileId=profile_id)
    assert detail["businessName"] == changed, f"GetProfile businessName {detail['businessName']!r}"
    assert "modifiedAt" in detail, f"an updated profile reads no modifiedAt: {sorted(detail)!r}"
    assert (detail["name"], detail["logging"], detail["logGroupName"]) == (name, "ENABLED", log_group), (
        f"GetProfile (name, logging, logGroupName) = "
        f"{(detail['name'], detail['logging'], detail.get('logGroupName'))!r}"
    )

    # The listing may show the update late; wait until it carries the new business name.
    deadline = time.monotonic() + 60
    while True:
        item = _summary(b2bi, profile_id)
        if item is not None and item.get("businessName") == changed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListProfiles never showed the updated profile: {item!r}")
        time.sleep(2)

    listed = {k: item.get(k) for k in _SHARED}
    read = {k: detail.get(k) for k in _SHARED}
    assert listed == read, f"ListProfiles entry {listed!r} differs from GetProfile {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
