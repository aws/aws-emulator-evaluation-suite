"""browser-proxy-port-above-65535-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-port-above-65535-rejected"
GROUP = "proxy-limits"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser tool every account can open sessions on.
_TOOL = "aws.browser.v1"
# A reserved name that never resolves: no session can reach a real proxy.
_HOST = "outbound.sim2real.invalid"


def _denial(ctx, agc, call) -> tuple[str, str]:
    """The code and message ``call`` is refused with; a session it starts is stopped, then this raises."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda s=made["sessionId"]: _shut(agc, s))
    raise AssertionError(f"the start was accepted, minting session {made.get('sessionId')!r}")


def _shut(agc, session_id: str) -> None:
    try:
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _names_ready(agc) -> set[str]:
    found: set[str] = set()
    tok = None
    for _ in range(20):
        q = {"browserIdentifier": _TOOL, "status": "READY", "maxResults": 100}
        if tok:
            q["nextToken"] = tok
        page = agc.list_browser_sessions(**q)
        found |= {s.get("name") for s in page["items"]}
        tok = page.get("nextToken")
        if not tok:
            break
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An external proxy's port is a TCP port: 65535 starts a READY browser session, and 65536 is
    refused with ValidationException with no session started for it.
    """
    agc = ctx.client("bedrock-agentcore")

    def through(name: str, port: int):
        return agc.start_browser_session(
            browserIdentifier=_TOOL,
            name=name,
            sessionTimeoutSeconds=300,
            proxyConfiguration={"proxies": [{"externalProxy": {"server": _HOST, "port": port}}]},
        )

    top = ctx.unique_name("sim2real-pxport-ok-")
    sid = through(top, 65535)["sessionId"]
    ctx.on_cleanup(lambda s=sid: _shut(agc, s))

    status = None
    for _ in range(20):
        status = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=sid)["status"]
        if status == "READY":
            break
        time.sleep(2)
    assert status == "READY", f"the session proxied on port 65535 is {status!r}, not READY"

    past = ctx.unique_name("sim2real-pxport-no-")
    got = _denial(ctx, agc, lambda: through(past, 65536))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'proxyConfiguration.proxies.1.member.externalProxy.port' "
        "failed to satisfy constraint: Member must have value less than or equal to 65535",
    ), f"proxy port 65536 answered {got!r}"

    ready: set[str] = set()
    for _ in range(10):
        ready = _names_ready(agc) & {top, past}
        if top in ready:
            break
        time.sleep(2)
    assert ready == {top}, f"READY sessions name {sorted(ready)!r}; expected only the port-65535 one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
