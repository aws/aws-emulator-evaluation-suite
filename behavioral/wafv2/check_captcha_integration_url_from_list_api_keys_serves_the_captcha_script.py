"""captcha-integration-url-from-list-api-keys-serves-the-captcha-script."""
from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "captcha-integration-url-from-list-api-keys-serves-the-captcha-script"
GROUP = "application-integration"
SERVICES = ["wafv2"]

_SCOPE = "REGIONAL"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _shape(url: str) -> str:
    """``url`` with its minted hex ids masked, so a message names its form and no identifier."""
    return re.sub(r"[0-9a-f]{8,}", "<id>", url)


def _fetch(url: str, verify):
    """(status, lower-cased headers, body bytes) of one GET; status None when nothing answered."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()
    except (OSError, http.client.HTTPException):
        return None, {}, b""


def _fetch_until_answered(url: str, ctx):
    """GET ``url`` until something answers other than not-found, backing off from 1 s."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(90.0, left - 60.0))
    delay = 1.0
    while True:
        got = _fetch(url, ctx.http_verify)
        if got[0] is not None and got[0] != 404:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {_shape(url)!r} never answered; last status {got[0]!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _listed_keys(waf) -> list[dict]:
    """Every regional API key summary, every page read."""
    keys: list[dict] = []
    marker = None
    while True:
        page = waf.list_api_keys(Scope=_SCOPE, Limit=100, **({"NextMarker": marker} if marker else {}))
        keys.extend(page.get("APIKeySummaries", []))
        marker = page.get("NextMarker")
        if not marker or not page.get("APIKeySummaries"):
            return keys


@tags(
    "axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
    "dp:endpoint", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """An API key minted for a token domain decrypts to that domain, and the CAPTCHA integration URL
    ListAPIKeys publishes serves the jsapi.js script that defines the AwsWafCaptcha API.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/waf-js-captcha-api.html
    """
    waf = ctx.client("wafv2")
    domain = f"{ctx.unique_name('sim2real-captcha-').lower()[:40]}.example.com"

    key = waf.create_api_key(Scope=_SCOPE, TokenDomains=[domain])["APIKey"]
    ctx.on_cleanup(_teardown(
        lambda k=key: waf.delete_api_key(Scope=_SCOPE, APIKey=k), "WAFNonexistentItemException",
    ))
    assert isinstance(key, str) and 1 <= len(key) <= 2048 and not any(c.isspace() for c in key), (
        f"CreateAPIKey returned a key of {len(key) if isinstance(key, str) else type(key).__name__} "
        "characters, not 1 to 2048 without whitespace"
    )

    decrypted = waf.get_decrypted_api_key(Scope=_SCOPE, APIKey=key)
    assert decrypted["TokenDomains"] == [domain], (
        f"the minted key decrypts to {len(decrypted['TokenDomains'])} token domain(s), not the one sent"
    )

    page = waf.list_api_keys(Scope=_SCOPE)
    published = page["ApplicationIntegrationURL"]
    url_form = rf"https://[0-9a-f]+\.{re.escape(ctx.region)}\.captcha-sdk\.[a-z0-9.-]+/[0-9a-f]+/"
    assert re.fullmatch(url_form, published), (
        f"ListAPIKeys published an integration URL of form {_shape(published)!r}, not "
        f"https://<id>.{ctx.region}.captcha-sdk.<domain>/<id>/"
    )
    mine: list[dict] = []
    deadline = time.monotonic() + 60.0
    while not mine and time.monotonic() < deadline:  # a new key may take a moment to list
        mine = [k for k in _listed_keys(waf) if k.get("APIKey") == key]
        if not mine:
            time.sleep(2.0)
    assert len(mine) == 1 and mine[0]["TokenDomains"] == [domain], (
        f"ListAPIKeys lists the minted key {len(mine)} time(s) with the domain it was made for"
    )

    status, headers, body = _fetch_until_answered(ctx.endpoint_url(published) + "jsapi.js", ctx)
    assert status == 200, f"GET jsapi.js answered {status!r}"
    ctype = headers.get("content-type", "")
    assert "javascript" in ctype, f"jsapi.js was served as {ctype!r}"
    text = body.decode("utf-8", "replace")
    assert "AwsWafCaptcha" in text, f"jsapi.js ({len(body)} bytes) does not define the AwsWafCaptcha API"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
