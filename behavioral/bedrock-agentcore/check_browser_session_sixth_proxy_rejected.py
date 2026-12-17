"""browser-session-sixth-proxy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-sixth-proxy-rejected"
GROUP = "proxy-limits"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser tool every account can open sessions on.
_TOOL = "aws.browser.v1"


def _proxies(count: int) -> list[dict]:
    """``count`` external proxies on reserved, never-resolving hosts, each routing its own domain."""
    return [
        {
            "externalProxy": {
                "server": f"gw{i}.sim2real.invalid",
                "port": 3128,
                "domainPatterns": [f".zone{i}.example"],
            }
        }
        for i in range(count)
    ]


def _refused(ctx, agc, call) -> tuple[str, str]:
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda s=resp['sessionId']: _halt(agc, s))
    raise AssertionError(f"the start was accepted, minting session {resp.get('sessionId')!r}")


def _halt(agc, session_id: str) -> None:
    try:
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _listed_ready(agc) -> set[str]:
    out: set[str] = set()
    marker = None
    for _ in range(20):
        req = {"browserIdentifier": _TOOL, "status": "READY", "maxResults": 100}
        if marker:
            req["nextToken"] = marker
        page = agc.list_browser_sessions(**req)
        out |= {row.get("name") for row in page["items"]}
        marker = page.get("nextToken")
        if not marker:
            break
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A browser session accepts at most five external proxies: five start a READY session, and a
    sixth makes StartBrowserSession refuse the request with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    agc = ctx.client("bedrock-agentcore")

    def begin(name: str, count: int):
        return agc.start_browser_session(
            browserIdentifier=_TOOL,
            name=name,
            sessionTimeoutSeconds=300,
            proxyConfiguration={"proxies": _proxies(count)},
        )

    five = ctx.unique_name("sim2real-px5-")
    sid = begin(five, 5)["sessionId"]
    ctx.on_cleanup(lambda s=sid: _halt(agc, s))

    state = None
    for _ in range(20):
        state = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=sid)["status"]
        if state == "READY":
            break
        time.sleep(2)
    assert state == "READY", f"the session with five proxies is {state!r}, not READY"

    six = ctx.unique_name("sim2real-px6-")
    answer = _refused(ctx, agc, lambda: begin(six, 6))
    assert answer == (
        "ValidationException",
        "1 validation error detected: Value at 'proxyConfiguration.proxies' failed to satisfy constraint: "
        "Member must have length less than or equal to 5",
    ), f"six proxies answered {answer!r}"

    seen: set[str] = set()
    for _ in range(10):
        seen = _listed_ready(agc) & {five, six}
        if five in seen:
            break
        time.sleep(2)
    assert seen == {five}, f"READY sessions name {sorted(seen)!r}; expected only the five-proxy one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
