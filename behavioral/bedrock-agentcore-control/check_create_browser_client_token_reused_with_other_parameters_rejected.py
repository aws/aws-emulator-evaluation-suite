"""create-browser-client-token-reused-with-other-parameters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-client-token-reused-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _browser_name(ctx, stem: str) -> str:
    """A name the SandboxName pattern accepts: alphanumerics and underscores, 48 at most."""
    raw = ctx.unique_name(stem)
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _refused(call):
    """The (code, message) pair ``call`` is refused with; raises if it succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _assert_browser_ids(ctx, answer: dict, name: str) -> None:
    """The id is the name, a hyphen and 10 alphanumerics; the ARN is this account's for it."""
    browser_id = answer["browserId"]
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", browser_id), (
        f"a browser id of length {len(browser_id)} is not its name, a hyphen and a "
        "10-character suffix"
    )
    assert re.fullmatch(
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:browser-custom/"
        + re.escape(browser_id),
        answer["browserArn"],
    ), "a browser ARN is not this account's and Region's browser-custom ARN for its id"


def _custom_browser_names(bac) -> set:
    names = set()
    kwargs = {"type": "CUSTOM", "maxResults": 50}
    while True:
        page = bac.list_browsers(**kwargs)
        names.update(b.get("name") for b in page["browserSummaries"])
        if not page.get("nextToken"):
            return names
        kwargs["nextToken"] = page["nextToken"]


def _drop_browser(bac, browser_id: str) -> None:
    try:
        bac.delete_browser(browserId=browser_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            if bac.get_browser(browserId=browser_id)["status"] == "DELETED":
                return
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("browser did not reach DELETED within two minutes of its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A clientToken already spent on one CreateBrowser is refused for a request naming another
    browser, which is then not created; the same request under a fresh token succeeds.
    """
    bac = ctx.client("bedrock-agentcore-control")
    token = ctx.unique_name("sim2real-browser-token-spent-once-")
    first_name = _browser_name(ctx, "sim2real_brfirst_")
    other_name = _browser_name(ctx, "sim2real_brother_")
    network = {"networkMode": "PUBLIC"}

    first = bac.create_browser(
        name=first_name, networkConfiguration=network, clientToken=token,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda bid=first["browserId"]: _drop_browser(bac, bid))
    _assert_browser_ids(ctx, first, first_name)

    def reuse():
        made = bac.create_browser(
            name=other_name, networkConfiguration=network, clientToken=token,
            tags={"sim2real": CHECK},
        )
        if made.get("browserId") and made["browserId"] != first["browserId"]:
            ctx.on_cleanup(lambda bid=made["browserId"]: _drop_browser(bac, bid))
        return made

    code, message = _refused(reuse)
    assert code == "ConflictException", f"reusing the token for another browser answered {code!r}"
    assert message.startswith(
        "Same client token used with different request parameters for resource id: "
    ) and message.endswith(f": {first['browserId']}"), (
        f"the token conflict was explained as a message of length {len(message)} that does not "
        "name the browser the token first created"
    )

    names = _custom_browser_names(bac)
    deadline = time.monotonic() + 60
    while first_name not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _custom_browser_names(bac)
    assert other_name not in names, "the refused request still created its browser"
    assert first_name in names, "the browser the token first created is missing from the list"

    control = bac.create_browser(
        name=other_name, networkConfiguration=network,
        clientToken=ctx.unique_name("sim2real-browser-token-fresh-one-"),
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda bid=control["browserId"]: _drop_browser(bac, bid))
    _assert_browser_ids(ctx, control, other_name)
    assert control["browserId"] != first["browserId"], (
        "the fresh-token request answered the first browser instead of creating its own"
    )
    assert control["status"] in ("CREATING", "READY"), (
        f"the fresh-token create started in status {control['status']!r}"
    )
    shown = bac.get_browser(browserId=control["browserId"])
    assert shown["name"] == other_name, f"GetBrowser names the new browser {shown['name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
