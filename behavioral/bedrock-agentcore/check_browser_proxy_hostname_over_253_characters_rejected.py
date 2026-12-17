"""browser-proxy-hostname-over-253-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-hostname-over-253-characters-rejected"
GROUP = "browser-proxy"
SERVICES = ["bedrock-agentcore"]

_BROWSER = "aws.browser.v1"
_MAX_HOST = 253
_SUFFIX = ".sim2real.invalid"


def _hostname(length: int) -> str:
    """A valid DNS name of exactly ``length`` characters: labels of at most 62, a reserved TLD."""
    left = length - len(_SUFFIX)
    labels = []
    while left > 0:
        size = min(62, left - 1) if left > 63 else left
        labels.append("r" * size)
        left -= size + 1
    host = ".".join(labels) + _SUFFIX
    assert len(host) == length, f"built a {len(host)}-character host, wanted {length}"
    return host


def _config(server: str) -> dict:
    return {"proxies": [{"externalProxy": {"server": server, "port": 8080}}]}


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


def _listed_names(agc) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {"browserIdentifier": _BROWSER, "maxResults": 100}
    while True:
        page = agc.list_browser_sessions(**kwargs)
        names.update(s.get("name", "") for s in page["items"])
        token = page.get("nextToken")
        if not token:
            return names
        kwargs["nextToken"] = token


def _await_listing(agc, want: str, budget_s: float = 60.0) -> set[str]:
    """Listed session names once ``want`` is among them; a start may reach the listing late."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _listed_names(agc)
        if want in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted session was not listed within {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A proxy server hostname may be 253 characters: that start succeeds and reads the host back,
    while a 254-character host of equally valid labels is refused with ValidationException.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-proxies.html
    """
    agc = ctx.client("bedrock-agentcore")
    at_limit = _hostname(_MAX_HOST)
    over_limit = _hostname(_MAX_HOST + 1)

    ok_name = ctx.unique_name("sim2real-pxyhost-")
    started = agc.start_browser_session(
        browserIdentifier=_BROWSER,
        name=ok_name,
        sessionTimeoutSeconds=600,
        proxyConfiguration=_config(at_limit),
    )
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda s=session_id: _stop(agc, s))

    got = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    stored = got["proxyConfiguration"]["proxies"][0]["externalProxy"]
    assert stored["server"] == at_limit, (
        f"the session kept a {len(stored['server'])}-character server, expected the 253 sent"
    )
    assert stored["port"] == 8080, f"the stored proxy port is {stored['port']!r}"

    long_name = ctx.unique_name("sim2real-pxyhost-")
    answer = _refused_start(
        ctx,
        agc,
        name=long_name,
        sessionTimeoutSeconds=600,
        proxyConfiguration=_config(over_limit),
    )
    assert answer == (
        "ValidationException",
        "1 validation error detected: Value at "
        "'proxyConfiguration.proxies.1.member.externalProxy.server' "
        "failed to satisfy constraint: Member must have length less than or equal to 253",
    ), f"a 254-character proxy hostname answered {answer!r}"

    names = _await_listing(agc, ok_name)
    assert long_name not in names, "the refused 254-character host still left a listed session"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
