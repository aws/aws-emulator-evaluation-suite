"""create-browser-client-token-replay-returns-the-same-browser."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-client-token-replay-returns-the-same-browser"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _sandbox_name(ctx, stem: str) -> str:
    """A browser name: a letter first, then letters, digits and underscores, at most 48."""
    raw = ctx.unique_name(stem)
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _browsers_named(bac, name: str) -> list:
    found = []
    token = None
    while True:
        kwargs = {"type": "CUSTOM", "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = bac.list_browsers(**kwargs)
        found.extend(b for b in page["browserSummaries"] if b.get("name") == name)
        token = page.get("nextToken")
        if not token:
            return found


def _remove_browser(bac, browser_id: str) -> None:
    try:
        bac.delete_browser(browserId=browser_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            state = bac.get_browser(browserId=browser_id)["status"]
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"browser still {state!r} two minutes after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateBrowser repeated with its clientToken and identical parameters answers with the
    same browser and creates no second one, while a fresh token for that name is a conflict.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = _sandbox_name(ctx, "sim2real_brtok_")
    token = ctx.unique_name("sim2real-create-browser-replay-token-")
    request = {
        "name": name,
        "description": "browser created once under one client token",
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }

    first = bac.create_browser(**request)
    browser_id = first["browserId"]
    ctx.on_cleanup(lambda bid=browser_id: _remove_browser(bac, bid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", browser_id), (
        f"the browser id of length {len(browser_id)} is not the name, a hyphen and a "
        "10-character suffix"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:browser-custom/"
        + re.escape(browser_id),
        first["browserArn"],
    ), "the browser ARN is not this account's and Region's browser-custom ARN for the id"

    second = bac.create_browser(**request)
    assert second["browserId"] == browser_id, (
        f"the replay answered browser id of length {len(second['browserId'])} that differs from "
        "the first call's id"
    )
    assert second["browserArn"] == first["browserArn"], (
        "the replay answered a different browser ARN than the first call"
    )
    assert second["createdAt"] == first["createdAt"], (
        f"the replay reported createdAt {second['createdAt']!r}, "
        f"the first call {first['createdAt']!r}"
    )

    listed = _browsers_named(bac, name)
    deadline = time.monotonic() + 60
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _browsers_named(bac, name)
    assert [b["browserId"] for b in listed] == [browser_id], (
        f"ListBrowsers holds {len(listed)} browser(s) named for this request, expected exactly "
        "the one the first call created"
    )

    code, message = _refusal(lambda: bac.create_browser(
        **{**request, "clientToken": ctx.unique_name("sim2real-create-browser-fresh-token-")}
    ))
    assert code == "ConflictException", f"a fresh token for the same name answered {code!r}"
    assert message.startswith("Browser with name '") and message.endswith(
        "' already exists in this account"
    ), f"the name conflict was explained as {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
