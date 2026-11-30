"""browser-session-proxy-secret-without-password-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-proxy-secret-without-password-rejected"
GROUP = "proxy"
SERVICES = ["bedrock-agentcore", "secretsmanager"]

# The AWS-managed browser every account can start sessions on.
_BROWSER = "aws.browser.v1"
# A reserved name that never resolves, so no session can reach a real proxy.
_PROXY_HOST = "proxy.sim2real.invalid"


def _refused_with(call) -> tuple[str, str]:
    """Run ``call`` expecting a ClientError and return its code and message."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the proxied session was expected to be refused, got session {out.get('sessionId')!r}")


def _forget_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _stop_browser(agc, session_id: str) -> None:
    """End the session and confirm TERMINATED before the credentials secret goes."""
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    last = None
    for _ in range(10):
        last = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["status"]
        if last == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError(f"browser session did not terminate; last status {last!r}")


def _ready_names(agc, names: set[str]) -> set[str]:
    """Which of ``names`` appear on READY sessions of the browser."""
    seen: set[str] = set()
    nxt = None
    for _ in range(20):
        req = {"browserIdentifier": _BROWSER, "status": "READY", "maxResults": 100}
        if nxt:
            req["nextToken"] = nxt
        resp = agc.list_browser_sessions(**req)
        seen |= {item.get("name") for item in resp["items"]} & names
        nxt = resp.get("nextToken")
        if not nxt:
            break
    return seen


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StartBrowserSession reads the proxy basicAuth secret by ARN: a JSON secret lacking password is
    refused and starts nothing, a secret with username and password starts a session, and adding
    the password to the refused secret lets the identical request start one."""
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    def make_secret(tag: str, body: dict) -> str:
        arn = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-xsvc-pxy-{tag}-"),
            Description="sim2real- proxy credentials for a browser session",
            SecretString=json.dumps(body),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ARN"]
        ctx.on_cleanup(lambda a=arn: _forget_secret(sm, a))
        return arn

    full = make_secret("full", {"username": "proxy.user", "password": "Pa55-word"})
    partial = make_secret("part", {"username": "proxy.user"})

    def open_session(name: str, secret_arn: str):
        return agc.start_browser_session(
            browserIdentifier=_BROWSER,
            name=name,
            sessionTimeoutSeconds=600,
            proxyConfiguration={
                "proxies": [
                    {
                        "externalProxy": {
                            "server": _PROXY_HOST,
                            "port": 3128,
                            "credentials": {"basicAuth": {"secretArn": secret_arn}},
                        }
                    }
                ]
            },
        )

    good_name = ctx.unique_name("sim2real-xsvc-pxy-ok-")
    good = open_session(good_name, full)["sessionId"]
    ctx.on_cleanup(lambda s=good: _stop_browser(agc, s))

    bad_name = ctx.unique_name("sim2real-xsvc-pxy-no-")
    answer = _refused_with(lambda: open_session(bad_name, partial))
    assert answer == (
        "ValidationException",
        "Failed to set up browser proxy: Field 'password' is missing or empty in secret",
    ), f"a credentials secret without password answered {answer!r}"

    # The listing may trail a start; wait for the control before judging the refused name.
    listed = _ready_names(agc, {good_name, bad_name})
    for _ in range(10):
        if good_name in listed:
            break
        time.sleep(2)
        listed = _ready_names(agc, {good_name, bad_name})
    assert listed == {good_name}, f"READY sessions carry {sorted(listed)!r}; expected only the control name"

    sm.put_secret_value(
        SecretId=partial, SecretString=json.dumps({"username": "proxy.user", "password": "Pa55-word"})
    )
    healed = None
    for attempt in range(8):
        try:
            healed = open_session(bad_name, partial)["sessionId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda s=healed: _stop_browser(agc, s))

    status = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=healed)["status"]
    assert status == "READY", f"the request after adding the password gave a {status!r} session"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
