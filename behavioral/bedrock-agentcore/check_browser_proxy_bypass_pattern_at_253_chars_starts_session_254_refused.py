"""browser-proxy-bypass-pattern-at-253-chars-starts-session-254-refused."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-bypass-pattern-at-253-chars-starts-session-254-refused"
GROUP = "proxy"
SERVICES = ["bedrock-agentcore"]

# AWS-managed system browser, present in every account.
_SYSTEM_BROWSER = "aws.browser.v1"


def _bypass_pattern(total: int) -> str:
    """A dotted domain pattern of exactly ``total`` characters under the reserved .example TLD."""
    tail = ".example"
    labels = []
    room = total - len(tail)
    while room > 0:
        size = min(63, room)
        labels.append(chr(ord("a") + len(labels)) * size)
        room -= size + 1
    pattern = ".".join(labels) + tail
    assert len(pattern) == total, f"built a {len(pattern)}-character pattern, wanted {total}"
    return pattern


def _refusal(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the session start was expected to be refused, got {sorted(out)!r}")


def _end_session(agc, session_id: str) -> None:
    """Stop the session and wait until it reads TERMINATED."""
    try:
        agc.stop_browser_session(browserIdentifier=_SYSTEM_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    status = None
    for _ in range(20):
        status = agc.get_browser_session(browserIdentifier=_SYSTEM_BROWSER, sessionId=session_id)["status"]
        if status == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError(f"browser session still {status!r} after stopping it")


def _ready_session_names(agc, wanted: set[str]) -> set[str]:
    """The subset of ``wanted`` naming READY sessions of the system browser."""
    found: set[str] = set()
    token = None
    for _ in range(20):
        req = {"browserIdentifier": _SYSTEM_BROWSER, "status": "READY", "maxResults": 100}
        if token:
            req["nextToken"] = token
        page = agc.list_browser_sessions(**req)
        found |= {s.get("name") for s in page["items"]} & wanted
        token = page.get("nextToken")
        if not token:
            return found
    return found


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A proxy bypass domain pattern may be 253 characters: such a session starts and reads the
    pattern back intact, while a 254-character pattern is refused and starts no session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    agc = ctx.client("bedrock-agentcore")
    # A host under the reserved .invalid TLD never resolves, so no traffic reaches any proxy.
    proxy_host = ctx.unique_name("sim2real-px-") + ".invalid"
    at_limit = _bypass_pattern(253)
    over_limit = _bypass_pattern(254)

    def start(name: str, pattern: str):
        return agc.start_browser_session(
            browserIdentifier=_SYSTEM_BROWSER,
            name=name,
            sessionTimeoutSeconds=600,
            proxyConfiguration={
                "proxies": [{"externalProxy": {"server": proxy_host, "port": 3128}}],
                "bypass": {"domainPatterns": [pattern]},
            },
        )

    kept_name = ctx.unique_name("sim2real-bypass-ok-")
    kept = start(kept_name, at_limit)["sessionId"]
    ctx.on_cleanup(lambda sid=kept: _end_session(agc, sid))

    read = agc.get_browser_session(browserIdentifier=_SYSTEM_BROWSER, sessionId=kept)
    assert read["status"] == "READY", f"the 253-character session reads {read['status']!r}, expected 'READY'"
    echoed = read["proxyConfiguration"]["bypass"]["domainPatterns"]
    assert echoed == [at_limit], (
        f"bypass patterns read back with lengths {[len(p) for p in echoed]!r}, expected [253]"
    )

    refused_name = ctx.unique_name("sim2real-bypass-no-")
    answer = _refusal(lambda: start(refused_name, over_limit))
    expected = (
        "1 validation error detected: Value at 'proxyConfiguration.bypass.domainPatterns' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 253, Member must have length greater than or equal to 1, Member must satisfy "
        r"regular expression pattern: (\.)?[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?"
        r"(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*, Member must not be null]"
    )
    assert answer == ("ValidationException", expected), f"a 254-character bypass pattern answered {answer!r}"

    listed = _ready_session_names(agc, {kept_name, refused_name})
    for _ in range(10):
        if kept_name in listed:
            break
        time.sleep(2)
        listed = _ready_session_names(agc, {kept_name, refused_name})
    assert listed == {kept_name}, f"READY sessions name {sorted(listed)!r}; expected only the 253-character one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
