"""get-authorization-token-ttl-expiry."""
from __future__ import annotations

import base64
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from behavioral_harness import tags

CHECK = "get-authorization-token-ttl-expiry"
GROUP = "visibility-timeout-ttl"
SERVICES = ["ecr"]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetAuthorizationToken returns a base64 "AWS:<password>" token whose expiresAt is 11-12
    hours out on each call; a registry v2 ping to the proxyEndpoint with it answers 200, and
    with its password's last character changed 400."""
    ecr = ctx.client("ecr")
    resp = ecr.get_authorization_token()
    data = resp["authorizationData"][0]
    token = data["authorizationToken"]
    expires_at = data["expiresAt"]
    proxy_endpoint = data["proxyEndpoint"]

    now = datetime.now(timezone.utc)
    ttl = (expires_at - now).total_seconds()
    # Amazon ECR authorization tokens are documented as valid for 12 hours.
    assert 11 * 3600 <= ttl <= 12 * 3600 + 120, f"expected a ~12h TTL, got {ttl}s"

    decoded = base64.b64decode(token).decode("utf-8")
    username, sep, password = decoded.partition(":")
    assert sep == ":" and username == "AWS" and len(password) > 0, (
        f"expected token to decode to 'AWS:<password>', got {decoded[:8]!r}"
    )
    parsed_endpoint = urllib.parse.urlsplit(proxy_endpoint)
    assert parsed_endpoint.scheme in ("https", "http") and parsed_endpoint.hostname, (
        f"expected an http(s) proxyEndpoint with a host, got {proxy_endpoint}"
    )

    # A second, independent call also carries its own ~12h TTL bound (not a fixed
    # clock-independent constant baked in once).
    resp2 = ecr.get_authorization_token()
    expires_at2 = resp2["authorizationData"][0]["expiresAt"]
    now2 = datetime.now(timezone.utc)
    ttl2 = (expires_at2 - now2).total_seconds()
    assert 11 * 3600 <= ttl2 <= 12 * 3600 + 120, f"expected a ~12h TTL, got {ttl2}s"

    # The token is genuinely usable right now: a Docker Registry v2 ping succeeds.
    status = _ping_registry(ctx, proxy_endpoint, token)
    assert status == 200, f"expected 200 OK pinging the registry with a fresh token, got {status}"

    # Tampering with the token's password bytes invalidates it for registry auth.
    # In practice the ECR authorization token password is a structured, signed blob
    # (not an opaque bearer secret); flipping its trailing byte breaks that structure,
    # so the registry rejects it as a malformed credential (400 Bad Request) rather
    # than a well-formed-but-wrong credential (401 Unauthorized).
    tampered_password = password[:-1] + ("0" if password[-1] != "0" else "1")
    tampered_token = base64.b64encode(f"AWS:{tampered_password}".encode()).decode()
    status_bad = _ping_registry(ctx, proxy_endpoint, tampered_token)
    assert status_bad == 400, f"expected 400 for a tampered token, got {status_bad}"


def _ping_registry(ctx, proxy_endpoint: str, token: str) -> int:
    """A registry v2 ping with ``token`` as Basic auth at the published proxyEndpoint, reached on
    the target; returns the HTTP status."""
    url = ctx.endpoint_url(proxy_endpoint.rstrip("/")) + "/v2/"
    req = urllib.request.Request(url, headers={"Authorization": f"Basic {token}"})
    try:
        with urllib.request.urlopen(req, timeout=15) as http_resp:
            return http_resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except urllib.error.URLError as exc:
        raise AssertionError(f"network unreachable to ECR registry endpoint: {exc}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
