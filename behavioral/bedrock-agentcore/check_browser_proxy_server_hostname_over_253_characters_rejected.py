"""browser-proxy-server-hostname-over-253-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-server-hostname-over-253-characters-rejected"
GROUP = "proxy-limits"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser tool every account can open sessions on.
_TOOL = "aws.browser.v1"
_PORT = 8080


def _hostname(total: int) -> str:
    """A DNS name of exactly ``total`` characters under the reserved .invalid TLD."""
    head = ".".join(["h" * 63] * 3)
    filler = total - len(head) - len(".invalid") - 1
    host = f"{head}.{'p' * filler}.invalid"
    assert len(host) == total, f"built a {len(host)}-character host for {total}"
    return host


def _refusal(ctx, agc, call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda s=out['sessionId']: _stop(agc, s))
    raise AssertionError(f"the session start was accepted with session {out.get('sessionId')!r}")


def _stop(agc, session_id: str) -> None:
    """Stop the session; a session already gone or ended is the goal."""
    try:
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _ready_session_names(agc) -> set[str]:
    names: set[str] = set()
    token = None
    for _ in range(20):
        req = {"browserIdentifier": _TOOL, "status": "READY", "maxResults": 100}
        if token:
            req["nextToken"] = token
        page = agc.list_browser_sessions(**req)
        names |= {s.get("name") for s in page["items"]}
        token = page.get("nextToken")
        if not token:
            break
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A browser session's external proxy server may be a hostname of 253 characters, the DNS limit;
    one of 254 characters is refused with ValidationException and no session starts for it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/bedrock-agentcore-limits.html
    """
    agc = ctx.client("bedrock-agentcore")

    def start(name: str, host: str):
        return agc.start_browser_session(
            browserIdentifier=_TOOL,
            name=name,
            sessionTimeoutSeconds=300,
            proxyConfiguration={"proxies": [{"externalProxy": {"server": host, "port": _PORT}}]},
        )

    at_limit = ctx.unique_name("sim2real-pxhost-ok-")
    session_id = start(at_limit, _hostname(253))["sessionId"]
    ctx.on_cleanup(lambda s=session_id: _stop(agc, s))

    status = None
    for _ in range(20):
        status = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)["status"]
        if status == "READY":
            break
        time.sleep(2)
    assert status == "READY", f"the session with a 253-character proxy host is {status!r}, not READY"

    over = ctx.unique_name("sim2real-pxhost-no-")
    got = _refusal(ctx, agc, lambda: start(over, _hostname(254)))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'proxyConfiguration.proxies.1.member.externalProxy.server' "
        "failed to satisfy constraint: Member must have length less than or equal to 253",
    ), f"a 254-character proxy host answered {got!r}"

    names = set()
    for _ in range(10):
        names = _ready_session_names(agc) & {at_limit, over}
        if at_limit in names:
            break
        time.sleep(2)
    assert names == {at_limit}, f"READY sessions name {sorted(names)!r}; expected only the 253-character one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
