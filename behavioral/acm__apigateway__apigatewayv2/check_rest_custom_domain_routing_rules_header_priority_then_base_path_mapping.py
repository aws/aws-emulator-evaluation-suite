"""rest-custom-domain-routing-rules-header-priority-then-base-path-mapping."""
from __future__ import annotations

import datetime
import json
import socket
import ssl
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "rest-custom-domain-routing-rules-header-priority-then-base-path-mapping"
GROUP = "custom-domain"
SERVICES = ["acm", "apigateway", "apigatewayv2"]

_TAG = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_BUSY = ("TooManyRequestsException",)
_ANSWER = '{"api": "%s"}'


def _teardown(undo, *not_found):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _patient(fn, *, attempts=10, pause_s=5.0):
    """fn() retried only while API Gateway answers TooManyRequestsException, bounded."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _BUSY or attempt == attempts - 1:
                raise
            time.sleep(pause_s * (attempt + 1))
    raise AssertionError("unreachable")


def _certificate_for(name):
    """A self-signed RSA-2048 certificate and key for ``name``, as PEM bytes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _release_certificate(acm, arn):
    """Delete the certificate once the deleted domain no longer holds it; raises past the bound."""
    deadline = time.monotonic() + 900
    backoff = 1.0
    while True:
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 10)


def _mock_api(ctx, apigw, label):
    """A REGIONAL REST API whose GET /x answers the mock body naming ``label``, on stage live."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-rr-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(
        lambda: _patient(lambda: apigw.delete_rest_api(restApiId=api_id)), "NotFoundException"
    ))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="x")["id"]
    where = {"restApiId": api_id, "resourceId": leaf, "httpMethod": "GET"}
    apigw.put_method(authorizationType="NONE", **where)
    apigw.put_integration(type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'},
                          **where)
    apigw.put_method_response(statusCode="200", **where)
    apigw.put_integration_response(
        statusCode="200", responseTemplates={"application/json": _ANSWER % label}, **where
    )
    _patient(lambda: apigw.create_deployment(restApiId=api_id, stageName="live"))
    return api_id


def _request(ctx, gateway_host, server_name, path, headers):
    """(status, body) of one GET to the published gateway host with ``server_name`` as SNI and
    Host plus ``headers``, or the transport error's text when no HTTP answer came."""
    url = urlsplit(ctx.endpoint_url(gateway_host))
    tls = ssl.create_default_context()
    # The domain presents a self-signed certificate this check imported; the routing is graded.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    extra = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    try:
        with socket.create_connection((url.hostname, url.port or 443), timeout=15) as raw:
            with tls.wrap_socket(raw, server_hostname=server_name) as conn:
                conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {server_name}\r\n{extra}"
                             "Connection: close\r\n\r\n".encode())
                data = b""
                while chunk := conn.recv(8192):
                    data += chunk
    except (OSError, ssl.SSLError) as exc:
        return f"{type(exc).__name__}: {exc}"
    head, _, body = data.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0].split(b" ")
    if len(first) < 2 or not first[1].isdigit():
        return None
    if b"transfer-encoding: chunked" in head.lower():
        joined, rest = b"", body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            joined, rest = joined + rest[:size], rest[size + 2:]
        body = joined
    return int(first[1]), body.decode(errors="replace")


def _which_api(ctx, gateway_host, domain, headers):
    """The API label one GET /x with ``headers`` reached, read until the domain answers 200."""
    deadline = time.monotonic() + 900
    last = None
    backoff = 1.0
    while time.monotonic() < deadline:
        last = _request(ctx, gateway_host, domain, "/x", headers)
        if isinstance(last, tuple) and last[0] == 200:
            return json.loads(last[1])["api"]
        time.sleep(backoff)
        backoff = min(backoff * 2, 3)
    raise AssertionError(f"GET /x with {headers!r} never answered 200; last {last!r}")


def _rules_live(ctx, gateway_host, domain):
    """Wait until each rule has reached the gateway: a rule is applied asynchronously, so the
    request each one alone claims is read until it lands there."""
    deadline = time.monotonic() + 300
    seen = None
    backoff = 1.0
    while time.monotonic() < deadline:
        seen = (_which_api(ctx, gateway_host, domain, {"x-version": "alpha"}),
                _which_api(ctx, gateway_host, domain, {"x-version": "beta"}))
        if seen == ("suffix", "beta"):
            return
        time.sleep(backoff)
        backoff = min(backoff * 2, 3)
    raise AssertionError(f"the routing rules never took effect; alpha and beta reached {seen!r}")


def _rule(v2, domain, priority, header, glob, api_id):
    """A routing rule sending requests whose ``header`` matches ``glob`` to api_id's live stage."""
    return _patient(lambda: v2.create_routing_rule(
        DomainName=domain, Priority=priority,
        Conditions=[{"MatchHeaders": {"AnyOf": [{"Header": header, "ValueGlob": glob}]}}],
        Actions=[{"InvokeApi": {"ApiId": api_id, "Stage": "live"}}],
    ))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On a REST domain in ROUTING_RULE_THEN_BASE_PATH_MAPPING mode, header glob rules route by
    priority (the lowest number wins when two match), the header name matches case-insensitively,
    and a request no rule matches falls back to the base path mapping.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-routing-rules.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-routing-mode.html
    """
    apigw, v2, acm = ctx.client("apigateway"), ctx.client("apigatewayv2"), ctx.client("acm")
    domain = ctx.unique_name("sim2real-rr-") + ".example.com"
    assert len(domain) <= 64, f"a certificate's first name is capped at 64 chars; {domain!r}"
    apis = {label: _mock_api(ctx, apigw, label) for label in ("fallback", "beta", "suffix")}

    cert_pem, key_pem = _certificate_for(domain)
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=_TAG_LIST)[
        "CertificateArn"
    ]
    ctx.on_cleanup(lambda: _release_certificate(acm, cert_arn))
    created = _patient(lambda: apigw.create_domain_name(
        domainName=domain, regionalCertificateArn=cert_arn, securityPolicy="TLS_1_2",
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
        routingMode="ROUTING_RULE_THEN_BASE_PATH_MAPPING",
    ))
    ctx.on_cleanup(_teardown(
        lambda: _patient(lambda: apigw.delete_domain_name(domainName=domain)), "NotFoundException"
    ))
    assert created.get("routingMode") == "ROUTING_RULE_THEN_BASE_PATH_MAPPING", (
        f"CreateDomainName must echo the routing mode, got {created.get('routingMode')!r}"
    )
    apigw.create_base_path_mapping(domainName=domain, restApiId=apis["fallback"], stage="live")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_base_path_mapping(domainName=domain, basePath="(none)"),
        "NotFoundException",
    ))
    first = _rule(v2, domain, 100, "x-version", "beta*", apis["beta"])
    ctx.on_cleanup(_teardown(lambda: v2.delete_routing_rule(
        DomainName=domain, RoutingRuleId=first["RoutingRuleId"]), "NotFoundException"))
    second = _rule(v2, domain, 200, "x-version", "*a", apis["suffix"])
    ctx.on_cleanup(_teardown(lambda: v2.delete_routing_rule(
        DomainName=domain, RoutingRuleId=second["RoutingRuleId"]), "NotFoundException"))

    deadline = time.monotonic() + 420
    backoff = 1.0
    while True:
        described = _patient(lambda: apigw.get_domain_name(domainName=domain))
        if described.get("domainNameStatus") == "AVAILABLE":
            break
        assert time.monotonic() < deadline, f"the domain never became AVAILABLE: {described!r}"
        time.sleep(backoff)
        backoff = min(backoff * 2, 5)
    gateway_host = described["regionalDomainName"]
    _rules_live(ctx, gateway_host, domain)

    routed = {
        "beta (both rules match)": _which_api(ctx, gateway_host, domain, {"x-version": "beta"}),
        "alpha (only *a)": _which_api(ctx, gateway_host, domain, {"x-version": "alpha"}),
        "upper-case header name": _which_api(ctx, gateway_host, domain, {"X-VERSION": "gamma"}),
        "Beta (value case differs)": _which_api(ctx, gateway_host, domain, {"x-version": "Beta"}),
        "no rule matches": _which_api(ctx, gateway_host, domain, {"x-version": "bet"}),
        "no header": _which_api(ctx, gateway_host, domain, {}),
    }
    assert routed == {
        "beta (both rules match)": "beta",
        "alpha (only *a)": "suffix",
        "upper-case header name": "suffix",
        "Beta (value case differs)": "suffix",
        "no rule matches": "fallback",
        "no header": "fallback",
    }, f"the routing rules and their fallback routed the requests as {routed!r}"

    listed = sorted(
        (r["Priority"], r["Actions"][0]["InvokeApi"]["ApiId"])
        for r in v2.list_routing_rules(DomainName=domain)["RoutingRules"]
    )
    assert listed == [(100, apis["beta"]), (200, apis["suffix"])], (
        f"the domain must list exactly its two rules, got priorities {[p for p, _ in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
