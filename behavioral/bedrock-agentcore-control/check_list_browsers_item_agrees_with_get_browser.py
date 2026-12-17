"""list-browsers-item-agrees-with-get-browser."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-browsers-item-agrees-with-get-browser"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_CUSTOM_BROWSER_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}$")
_SHARED = ("browserArn", "browserId", "createdAt", "description", "lastUpdatedAt", "name", "status")


def _poll(read, done, *, what, budget_s=240.0):
    """Re-read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _drop_browser(control, browser_id, budget_s=300.0):
    """Delete the browser once it is out of CREATING and wait until it is DELETED or not found."""
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = control.get_browser(browserId=browser_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if not asked and status not in ("CREATING", "DELETING"):
            try:
                control.delete_browser(browserId=browser_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: browser still {status!r} after {budget_s}s")
        time.sleep(2.0)


def _summary(control, browser_id, browser_type):
    """The ListBrowsers summary of ``browser_id`` under ``type=browser_type``, or None."""
    pages = control.get_paginator("list_browsers").paginate(type=browser_type)
    for page in pages:
        for item in page["browserSummaries"]:
            if item["browserId"] == browser_id:
                return item
    return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a READY custom browser, its ListBrowsers item and GetBrowser agree on ARN, id, name,
    description, status and both timestamps, and the item is listed under CUSTOM, not SYSTEM.
    """
    control = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2real_lsbrowser_")
    description = "browser listed and read back"

    created = control.create_browser(
        name=name,
        description=description,
        networkConfiguration={"networkMode": "PUBLIC"},
        tags={"sim2real": CHECK},
    )
    browser_id = created["browserId"]
    ctx.on_cleanup(lambda: _drop_browser(control, browser_id))
    assert _CUSTOM_BROWSER_ID.match(browser_id), (
        f"CreateBrowser returned a browserId of {len(browser_id)} chars outside the custom-browser id pattern"
    )
    arn_fields = created["browserArn"].split(":")
    assert arn_fields[2:5] == ["bedrock-agentcore", ctx.region, ctx.account], (
        "the browser ARN is not a bedrock-agentcore ARN in the caller's region and account"
    )
    assert arn_fields[5].rsplit("/", 1)[-1] == browser_id, "the browser ARN's resource segment does not end with its id"

    got = _poll(
        lambda: control.get_browser(browserId=browser_id),
        lambda b: b["status"] not in ("CREATING",),
        what="browser leaves CREATING",
    )
    assert got["status"] == "READY", f"the browser settled at {got['status']!r}, expected READY"
    assert got["name"] == name and got.get("description") == description, (
        f"GetBrowser reads name {got['name']!r}, description {got.get('description')!r}"
    )

    item = _poll(
        lambda: _summary(control, browser_id, "CUSTOM"),
        lambda s: s is not None and s["status"] == got["status"],
        what="ListBrowsers(type=CUSTOM) shows the READY browser",
    )
    disagree = {f: (item.get(f), got.get(f)) for f in _SHARED if item.get(f) != got.get(f)}
    assert not disagree, f"ListBrowsers and GetBrowser disagree (list, get): {disagree!r}"
    assert set(_SHARED) <= set(item), f"the list item lacks {sorted(set(_SHARED) - set(item))!r}"

    again = control.get_browser(browserId=browser_id)
    assert again["lastUpdatedAt"] == got["lastUpdatedAt"], "a read alone moved the browser's lastUpdatedAt"

    assert _summary(control, browser_id, "SYSTEM") is None, "the custom browser is listed under type SYSTEM"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
