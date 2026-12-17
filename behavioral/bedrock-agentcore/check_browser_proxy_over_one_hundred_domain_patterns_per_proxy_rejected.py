"""browser-proxy-over-one-hundred-domain-patterns-per-proxy-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-over-one-hundred-domain-patterns-per-proxy-rejected"
GROUP = "browser-proxy"
SERVICES = ["bedrock-agentcore"]

_BROWSER = "aws.browser.v1"
_PER_PROXY = 100
_RELAY = "egress-relay.sim2real.invalid"


def _patterns(count: int) -> list[str]:
    """``count`` distinct subdomain-matching patterns under a reserved documentation domain."""
    return [f".zone{i:03d}.example.com" for i in range(count)]


def _config(count: int) -> dict:
    return {
        "proxies": [
            {"externalProxy": {"server": _RELAY, "port": 3128, "domainPatterns": _patterns(count)}}
        ]
    }


def _stop(agc, session_id: str) -> None:
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused_start(ctx, agc, **request) -> tuple[str, str]:
    """(code, message) refusing a session start; an accepted start is stopped, then raises."""
    try:
        result = agc.start_browser_session(browserIdentifier=_BROWSER, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda s=result["sessionId"]: _stop(agc, s))
    raise AssertionError("expected a refusal, but the session started")


def _session_names(agc) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"browserIdentifier": _BROWSER, "maxResults": 100}
    while True:
        page = agc.list_browser_sessions(**kwargs)
        names.update(s.get("name", "") for s in page["items"])
        token = page.get("nextToken")
        if not token:
            return names
        kwargs["nextToken"] = token


def _names_once_listed(agc, want: str, budget_s: float = 60.0) -> set[str]:
    """All session names, read once ``want`` shows up; the listing may trail a start."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _session_names(agc)
        if want in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted session was not listed within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One proxy holds up to 100 domainPatterns: 100 start a session that reads all of them back,
    and 101 on that proxy are refused with ValidationException and open no session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-proxies.html
    """
    agc = ctx.client("bedrock-agentcore")

    full_name = ctx.unique_name("sim2real-pxy100-")
    started = agc.start_browser_session(
        browserIdentifier=_BROWSER,
        name=full_name,
        sessionTimeoutSeconds=600,
        proxyConfiguration=_config(_PER_PROXY),
    )
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda s=session_id: _stop(agc, s))

    got = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    stored = got["proxyConfiguration"]["proxies"][0]["externalProxy"]
    assert stored["domainPatterns"] == _patterns(_PER_PROXY), (
        f"the session kept {len(stored['domainPatterns'])} patterns starting "
        f"{stored['domainPatterns'][:2]!r}; expected the 100 sent, in order"
    )
    assert stored["server"] == _RELAY, f"the stored proxy server is {stored['server']!r}"

    over_name = ctx.unique_name("sim2real-pxy101-")
    answer = _refused_start(
        ctx,
        agc,
        name=over_name,
        sessionTimeoutSeconds=600,
        proxyConfiguration=_config(_PER_PROXY + 1),
    )
    assert answer == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'proxyConfiguration.proxies.1.member.externalProxy.domainPatterns' "
        "failed to satisfy constraint: Member must have length less than or equal to 100",
    ), f"101 domainPatterns on one proxy answered {answer!r}"

    names = _names_once_listed(agc, full_name)
    assert over_name not in names, "the refused 101-pattern start still left a listed session"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
