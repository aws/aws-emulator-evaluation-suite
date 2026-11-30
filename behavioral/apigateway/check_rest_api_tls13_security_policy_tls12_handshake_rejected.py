"""rest-api-tls13-security-policy-tls12-handshake-rejected."""
from __future__ import annotations

import http.client
import json
import ssl
import time
from urllib.parse import urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-tls13-security-policy-tls12-handshake-rejected"
GROUP = "security-policy"
SERVICES = ["apigateway"]

_TLS13_ONLY = "SecurityPolicy_TLS13_1_3_2025_09"
_PAYLOAD = {"served": "tls-policy-probe"}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _wait_available(ag, api_id: str) -> dict:
    """Poll GetRestApi until the API leaves its creating/updating status."""
    deadline = time.monotonic() + 150
    while True:
        api = ag.get_rest_api(restApiId=api_id)
        status = api.get("apiStatus", "AVAILABLE")
        if status == "AVAILABLE":
            return api
        assert status != "FAILED", f"REST API {api_id} reached apiStatus FAILED: {api!r}"
        assert time.monotonic() < deadline, f"REST API never reached AVAILABLE; last {status!r}"
        time.sleep(3)


def _build_api(ctx, ag, **extra) -> tuple[str, str]:
    """A REGIONAL REST API whose GET / is an AWS_IAM MOCK; returns (id, stage)."""
    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-tlspol-"),
        description="sim2real security policy handshake probe",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
        **extra,
    )
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = _wait_available(ag, api_id)["rootResourceId"]
    assert root == api["rootResourceId"], f"root resource moved: {api['rootResourceId']!r} -> {root!r}"

    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps(_PAYLOAD)},
    )
    stage = "probe"
    ag.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))
    return api_id, stage


def _tls_context(ctx, version: ssl.TLSVersion) -> ssl.SSLContext:
    """A client context pinned to exactly one TLS version, verifying as the target requires."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    tls.minimum_version = version
    tls.maximum_version = version
    return tls


def _signed_get(ctx, url: str, version: ssl.TLSVersion) -> tuple[str, int, str]:
    """SigV4-signed GET of ``url`` over one TLS version: (negotiated version, status, body)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    parts = urlsplit(url)
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=15,
                                       context=_tls_context(ctx, version))
    try:
        conn.request("GET", parts.path or "/", headers=dict(req.headers.items()))
        resp = conn.getresponse()
        return conn.sock.version(), resp.status, resp.read().decode()
    finally:
        conn.close()


def _served(ctx, url: str, version: ssl.TLSVersion) -> tuple[str, int, str]:
    """Poll a signed GET until the new stage serves 200; transport errors count as not yet."""
    deadline = time.monotonic() + 420
    while True:
        try:
            got = _signed_get(ctx, url, version)
        except (ssl.SSLError, OSError) as exc:
            last: object = repr(exc)
        else:
            if got[1] == 200:
                return got
            last = got
        assert time.monotonic() < deadline, (
            f"stage {url} never served 200 over {version.name}; last {last!r}"
        )
        time.sleep(3)


def _refused(ctx, url: str, version: ssl.TLSVersion) -> None:
    """Poll until a handshake pinned to ``version`` fails at the TLS layer, with no HTTP answer."""
    deadline = time.monotonic() + 60
    while True:
        try:
            last = _signed_get(ctx, url, version)
        # Only a TLS alert is the policy's refusal; a reset or timeout is not, so OSError is not
        # caught here as it is while waiting for the stage in _served.
        except ssl.SSLError:
            return
        assert time.monotonic() < deadline, (
            f"a {version.name}-only client was still served by {url}: {last!r}"
        )
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST API under a TLS 1.3-only security policy refuses a TLS 1.2 handshake at its stage
    and serves the same signed request over TLS 1.3, while a default-policy API serves TLS 1.2.
    """
    ag = ctx.client("apigateway")

    # The legal neighbour: a TLS 1.2 client against an API on the default security policy.
    open_id, open_stage = _build_api(ctx, ag)
    strict_id, strict_stage = _build_api(ctx, ag, securityPolicy=_TLS13_ONLY,
                                         endpointAccessMode="BASIC")

    open_url = ctx.rest_api_url(open_id, open_stage) + "/"
    version, status, body = _served(ctx, open_url, ssl.TLSVersion.TLSv1_2)
    assert version == "TLSv1.2", f"a TLS 1.2-only client negotiated {version!r} with the default"
    assert json.loads(body) == _PAYLOAD, f"the default-policy stage answered {status} {body!r}"

    stored = ag.get_rest_api(restApiId=strict_id)
    assert stored.get("securityPolicy") == _TLS13_ONLY, (
        f"GetRestApi reports securityPolicy {stored.get('securityPolicy')!r}, expected {_TLS13_ONLY!r}"
    )
    strict_url = ctx.rest_api_url(strict_id, strict_stage) + "/"
    version, status, body = _served(ctx, strict_url, ssl.TLSVersion.TLSv1_3)
    assert version == "TLSv1.3", f"a TLS 1.3-only client negotiated {version!r}"
    assert json.loads(body) == _PAYLOAD, f"the MOCK stage answered {status} {body!r}"

    _refused(ctx, strict_url, ssl.TLSVersion.TLSv1_2)
    # The refusal is the version's, not an outage: TLS 1.3 is still served right after it.
    version, status, body = _signed_get(ctx, strict_url, ssl.TLSVersion.TLSv1_3)
    assert (version, status) == ("TLSv1.3", 200), (
        f"after the TLS 1.2 refusal a TLS 1.3 request got {version!r} {status} {body!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
