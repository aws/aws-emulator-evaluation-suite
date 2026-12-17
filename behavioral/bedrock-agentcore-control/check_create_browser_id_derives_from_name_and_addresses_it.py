"""create-browser-id-derives-from-name-and-addresses-it."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-id-derives-from-name-and-addresses-it"
GROUP = "identity"
SERVICES = ["bedrock-agentcore-control"]


def _sandbox_name(ctx, prefix: str) -> str:
    """A unique name within the 48 letters, digits and underscores a browser name allows."""
    raw = ctx.unique_name(prefix)
    return "".join(c if c.isalnum() else "_" for c in raw)[:48]


def _summaries(control) -> dict:
    """Every custom browser summary by browserId, across all pages."""
    found, token = {}, None
    while True:
        kwargs = {"type": "CUSTOM", "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = control.list_browsers(**kwargs)
        found.update({s["browserId"]: s for s in page["browserSummaries"]})
        token = page.get("nextToken")
        if not token:
            return found


def _until(read, done, what: str, budget_s: float = 180.0):
    """Read until ``done(answer)`` holds; raise naming the last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last answer {answer!r}")
        time.sleep(2.0)


def _status_or_gone(control, browser_id: str):
    try:
        return control.get_browser(browserId=browser_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_browser(control, browser_id: str) -> None:
    """Delete the browser and wait until it reads as gone."""
    try:
        control.delete_browser(browserId=browser_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _status_or_gone(control, browser_id), lambda s: s in ("GONE", "DELETED"),
           f"browser {browser_id!r} leaving after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateBrowser returns a browserId made of the browser's name, a hyphen and a 10-character
    suffix; that id ends the returned ARN and addresses the browser in Get and List.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateBrowser.html
    """
    control = ctx.client("bedrock-agentcore-control")
    made = {}
    for prefix in ("sim2real-brwa-", "sim2real-brwb-"):
        name = _sandbox_name(ctx, prefix)
        answer = control.create_browser(
            name=name, networkConfiguration={"networkMode": "PUBLIC"}, tags={"sim2real": CHECK}
        )
        browser_id = answer["browserId"]
        ctx.on_cleanup(lambda bid=browser_id: _delete_browser(control, bid))
        made[name] = answer

    ids = [a["browserId"] for a in made.values()]
    assert len(set(ids)) == 2, f"two browsers came back with the same browserId: {ids!r}"

    arn_shape = re.compile(
        rf"^arn:aws:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:browser-custom/(.+)$"
    )
    for name, answer in made.items():
        browser_id = answer["browserId"]
        assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", browser_id), (
            f"browserId {browser_id!r} is not the name {name!r} plus a 10-character suffix"
        )
        match = arn_shape.match(answer["browserArn"])
        assert match and match.group(1) == browser_id, (
            f"browserArn {answer['browserArn']!r} does not end in browser-custom/<browserId> "
            f"in this region and account"
        )

        ready = _until(
            lambda bid=browser_id: control.get_browser(browserId=bid),
            lambda r: r["status"] in ("READY", "CREATE_FAILED"),
            f"browser {browser_id!r} leaving CREATING",
        )
        assert ready["status"] == "READY", f"browser {browser_id!r} ended {ready['status']!r}"
        assert (ready["browserId"], ready["browserArn"], ready["name"]) == (
            browser_id, answer["browserArn"], name
        ), f"GetBrowser by the created id answered {ready!r}"

    listed = _until(lambda: _summaries(control), lambda s: set(ids) <= set(s),
                    "both browsers appearing in ListBrowsers")
    for name, answer in made.items():
        row = listed[answer["browserId"]]
        assert (row["browserArn"], row["name"]) == (answer["browserArn"], name), (
            f"ListBrowsers summary for the created id was {row!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
