"""start-browser-session-literal-proxy-credentials-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-browser-session-literal-proxy-credentials-rejected"
GROUP = "browser"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser every account can start sessions on without creating one.
_BROWSER = "aws.browser.v1"


def _stop(agc, session_id: str) -> None:
    """Stop the session; a session already stopped or gone needs nothing more."""
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _named(agc, name: str) -> list:
    found, token = [], None
    while True:
        kwargs = {"browserIdentifier": _BROWSER, "maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = agc.list_browser_sessions(**kwargs)
        found.extend(s["sessionId"] for s in page["items"] if s.get("name") == name)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Proxy basic authentication takes a Secrets Manager secret ARN: a literal user:password in its
    place is refused and starts no session, while the same start without a proxy succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-proxies.html
    """
    agc = ctx.client("bedrock-agentcore")
    refused_name = ctx.unique_name("sim2real-brw-proxy-")
    control_name = ctx.unique_name("sim2real-brw-plain-")
    proxy = {"proxies": [{"externalProxy": {
        "server": "proxy.example.com", "port": 8080,
        "credentials": {"basicAuth": {"secretArn": "proxy_user:secure_password"}},
    }}]}

    code, message = _refused(lambda: agc.start_browser_session(
        browserIdentifier=_BROWSER, name=refused_name, sessionTimeoutSeconds=300,
        proxyConfiguration=proxy,
    ))
    assert code == "ValidationException", f"literal proxy credentials were refused with {code!r}"
    assert message == (
        "1 validation error detected: Value at "
        "'proxyConfiguration.proxies.1.member.externalProxy.credentials.basicAuth.secretArn' "
        "failed to satisfy constraint: Member must satisfy regular expression pattern: "
        "arn:aws(-[a-z-]+)?:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[a-zA-Z0-9/_+=.@-]+"
    ), f"literal proxy credentials were refused with message {message!r}"

    started = agc.start_browser_session(browserIdentifier=_BROWSER, name=control_name,
                                        sessionTimeoutSeconds=300)
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda: _stop(agc, session_id))
    assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", session_id), (
        f"the plain start answered a session id of {len(session_id)} characters outside [0-9a-zA-Z]{{1,40}}"
    )

    deadline = time.monotonic() + 60
    listed = _named(agc, control_name)
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _named(agc, control_name)
    assert listed == [session_id], f"the plain start lists {len(listed)} session(s) under its name"
    assert _named(agc, refused_name) == [], "the refused proxy start left a session under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
