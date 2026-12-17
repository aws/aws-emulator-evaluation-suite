"""browser-session-read-names-proxy-secret-arn-not-its-value."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-read-names-proxy-secret-arn-not-its-value"
GROUP = "credentials"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed browser tool, available in every account without a create.
_TOOL = "aws.browser.v1"
# A reserved TLD (RFC 2606): no proxy behind it ever answers.
_SERVER = "egress-proxy.check.invalid"
_PORT = 8443


def _drop_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _end_session(agc, session_id: str) -> None:
    """Stop the session and wait for TERMINATED, so the secret outlives every use of it."""
    try:
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    status = None
    for _ in range(15):
        status = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)["status"]
        if status == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError(f"browser session never reached TERMINATED; last status {status!r}")


def _raw_bodies(agc) -> list:
    """Collect the undecoded body of every GetBrowserSession / ListBrowserSessions answer."""
    bodies: list = []

    def keep(http_response, **_):
        bodies.append(http_response.content.decode("utf-8", "replace"))

    agc.meta.events.register("after-call.bedrock-agentcore.GetBrowserSession", keep)
    agc.meta.events.register("after-call.bedrock-agentcore.ListBrowserSessions", keep)
    return bodies


def _listed(agc, session_id: str):
    token = None
    for _ in range(20):
        req = {"browserIdentifier": _TOOL, "maxResults": 50}
        if token:
            req["nextToken"] = token
        page = agc.list_browser_sessions(**req)
        for item in page["items"]:
            if item["sessionId"] == session_id:
                return item
        token = page.get("nextToken")
        if not token:
            return None
    return None


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A browser session started behind an authenticated proxy reports the credentials only as the
    Secrets Manager ARN: no read of the session ever carries the stored username or password.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_GetBrowserSession.html
    """
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")
    bodies = _raw_bodies(agc)

    user = f"pxuser{uuid.uuid4().hex[:12]}"
    password = f"Px-{uuid.uuid4().hex}"
    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-brw-proxy-cred-"),
        Description="sim2real- basic-auth credentials for a browser proxy",
        SecretString=json.dumps({"username": user, "password": password}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda a=secret_arn: _drop_secret(sm, a))

    proxy = {
        "proxies": [
            {
                "externalProxy": {
                    "server": _SERVER,
                    "port": _PORT,
                    "domainPatterns": [".example.com"],
                    "credentials": {"basicAuth": {"secretArn": secret_arn}},
                }
            }
        ],
        "bypass": {"domainPatterns": [".example.org"]},
    }
    started = agc.start_browser_session(
        browserIdentifier=_TOOL,
        name=ctx.unique_name("sim2real-brw-proxy-"),
        sessionTimeoutSeconds=600,
        proxyConfiguration=proxy,
    )
    session_id = started["sessionId"]
    ctx.on_cleanup(lambda s=session_id: _end_session(agc, s))
    assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", session_id), f"the started session id has shape len={len(session_id)}"

    # A new session may report a transitional status before it is READY.
    got = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    for _ in range(20):
        if got["status"] == "READY":
            break
        time.sleep(2)
        got = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    else:
        raise AssertionError(f"the proxied session never reached READY; last status {got['status']!r}")
    proxies = got["proxyConfiguration"]["proxies"]
    assert len(proxies) == 1, f"expected the one configured proxy, got {len(proxies)}: {proxies!r}"
    external = proxies[0]["externalProxy"]
    assert (external["server"], external["port"]) == (_SERVER, _PORT), (
        f"proxy endpoint read back as {(external['server'], external['port'])!r}, expected {(_SERVER, _PORT)!r}"
    )
    assert external["credentials"] == {"basicAuth": {"secretArn": secret_arn}}, (
        f"credentials read back as {sorted(external['credentials'])!r} with basicAuth keys "
        f"{sorted(external['credentials'].get('basicAuth', {}))!r}; expected only basicAuth.secretArn "
        f"naming the created secret"
    )

    # Rotating the stored value changes nothing the session read reports.
    rotated = f"Px-{uuid.uuid4().hex}"
    sm.put_secret_value(SecretId=secret_arn, SecretString=json.dumps({"username": user, "password": rotated}))
    again = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    assert again["proxyConfiguration"] == got["proxyConfiguration"], (
        "the session's proxy configuration changed after the secret value was rotated"
    )

    item = None
    for _ in range(10):
        item = _listed(agc, session_id)
        if item is not None:
            break
        time.sleep(2)
    assert item is not None, "ListBrowserSessions never listed the started session"

    assert len(bodies) >= 3, f"expected at least three session reads captured, got {len(bodies)}"
    for secret_part, label in ((user, "username"), (password, "password"), (rotated, "rotated password")):
        leaking = [i for i, body in enumerate(bodies) if secret_part in body]
        assert leaking == [], f"the stored {label} appeared in session read bodies {leaking!r} of {len(bodies)}"
    assert all(secret_arn in body for body in bodies[:2]), (
        "a GetBrowserSession body did not name the credentials secret ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
