"""browser-proxy-domain-pattern-over-253-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-domain-pattern-over-253-characters-rejected"
GROUP = "proxy-limits"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser tool every account can open sessions on.
_TOOL = "aws.browser.v1"
# A reserved name that never resolves: no session can reach a real proxy.
_PROXY = "relay.sim2real.invalid"


def _pattern(size: int) -> str:
    """A leading-dot domain pattern of exactly ``size`` characters ending in .example."""
    labels = ".".join(["d" * 63] * 3)
    pad = size - len(labels) - len(".example") - 2
    pattern = f".{labels}.{'q' * pad}.example"
    assert len(pattern) == size, f"built a {len(pattern)}-character pattern for {size}"
    return pattern


def _code_and_message(ctx, agc, call) -> tuple[str, str]:
    """What ``call`` is refused with; an accepted call raises naming the session."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda s=resp['sessionId']: _end_session(agc, s))
    raise AssertionError(f"the start was accepted, minting session {resp.get('sessionId')!r}")


def _end_session(agc, session_id: str) -> None:
    try:
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _ready_names(agc) -> set[str]:
    """Names on the tool's READY sessions, across every page."""
    seen: set[str] = set()
    nxt = None
    for _ in range(20):
        args = {"browserIdentifier": _TOOL, "status": "READY", "maxResults": 100}
        if nxt:
            args["nextToken"] = nxt
        resp = agc.list_browser_sessions(**args)
        seen |= {item.get("name") for item in resp["items"]}
        nxt = resp.get("nextToken")
        if not nxt:
            break
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A proxy's domain pattern routes hosts by a DNS name of at most 253 characters: a 253-character
    pattern starts a READY session and a 254-character one is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    agc = ctx.client("bedrock-agentcore")

    def open_with(name: str, pattern: str):
        proxy = {"server": _PROXY, "port": 3128, "domainPatterns": [pattern]}
        return agc.start_browser_session(
            browserIdentifier=_TOOL,
            name=name,
            sessionTimeoutSeconds=300,
            proxyConfiguration={"proxies": [{"externalProxy": proxy}]},
        )

    fits = ctx.unique_name("sim2real-pxdom-ok-")
    sid = open_with(fits, _pattern(253))["sessionId"]
    ctx.on_cleanup(lambda s=sid: _end_session(agc, s))

    state = None
    for _ in range(20):
        state = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=sid)["status"]
        if state == "READY":
            break
        time.sleep(2)
    assert state == "READY", f"the session routing a 253-character pattern is {state!r}, not READY"

    too_long = ctx.unique_name("sim2real-pxdom-no-")
    answer = _code_and_message(ctx, agc, lambda: open_with(too_long, _pattern(254)))
    assert answer == (
        "ValidationException",
        "1 validation error detected: Value at 'proxyConfiguration.proxies.1.member.externalProxy.domainPatterns' "
        "failed to satisfy constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 253, Member must have length greater than or equal to 1, Member must satisfy regular "
        r"expression pattern: (\.)?[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}"
        r"[a-zA-Z0-9])?)*, Member must not be null]",
    ), f"a 254-character domain pattern answered {answer!r}"

    names: set[str] = set()
    for _ in range(10):
        names = _ready_names(agc) & {fits, too_long}
        if fits in names:
            break
        time.sleep(2)
    assert names == {fits}, f"READY sessions name {sorted(names)!r}; expected only the 253-character one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
