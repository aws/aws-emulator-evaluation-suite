"""browser-proxy-domain-patterns-beyond-one-hundred-in-total-kept."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-proxy-domain-patterns-beyond-one-hundred-in-total-kept"
GROUP = "browser-proxy"
SERVICES = ["bedrock-agentcore"]

_BROWSER = "aws.browser.v1"
_PRIMARY = "primary-relay.sim2real.invalid"
_SECONDARY = "secondary-relay.sim2real.invalid"


def _patterns(prefix: str, count: int) -> list[str]:
    """``count`` distinct patterns under a reserved documentation domain."""
    return [f".{prefix}{i:03d}.example.org" for i in range(count)]


def _stop(agc, session_id: str) -> None:
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Pattern bounds apply per list, not to their sum: two proxies with 60 and 41 patterns plus
    100 bypass patterns (201 in all) start a session that keeps every list whole and in order.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-proxies.html
    """
    agc = ctx.client("bedrock-agentcore")
    first = _patterns("east", 60)
    second = _patterns("west", 41)
    direct = _patterns("direct", 100)

    started = agc.start_browser_session(
        browserIdentifier=_BROWSER,
        name=ctx.unique_name("sim2real-pxytotal-"),
        sessionTimeoutSeconds=600,
        proxyConfiguration={
            "proxies": [
                {"externalProxy": {"server": _PRIMARY, "port": 3128, "domainPatterns": first}},
                {"externalProxy": {"server": _SECONDARY, "port": 8080, "domainPatterns": second}},
            ],
            "bypass": {"domainPatterns": direct},
        },
    )
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda s=session_id: _stop(agc, s))

    got = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    proxies = [p["externalProxy"] for p in got["proxyConfiguration"]["proxies"]]
    assert [(p["server"], p["port"]) for p in proxies] == [(_PRIMARY, 3128), (_SECONDARY, 8080)], (
        f"stored proxies were {[(p['server'], p['port']) for p in proxies]!r}"
    )
    assert proxies[0]["domainPatterns"] == first, (
        f"the first proxy kept {len(proxies[0]['domainPatterns'])} of its 60 patterns"
    )
    assert proxies[1]["domainPatterns"] == second, (
        f"the second proxy kept {len(proxies[1]['domainPatterns'])} of its 41 patterns"
    )
    kept_direct = got["proxyConfiguration"]["bypass"]["domainPatterns"]
    assert kept_direct == direct, f"the bypass kept {len(kept_direct)} of its 100 patterns"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
