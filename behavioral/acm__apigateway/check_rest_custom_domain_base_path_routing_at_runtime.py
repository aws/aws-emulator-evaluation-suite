"""rest-custom-domain-base-path-routing-at-runtime."""
from __future__ import annotations

import datetime
import json
import socket
import ssl
import time
from urllib.parse import urlsplit

import requests
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "rest-custom-domain-base-path-routing-at-runtime"
GROUP = "custom-domain"
SERVICES = ["acm", "apigateway"]

_TAG = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_BUSY = ("TooManyRequestsException",)

# The mock answer names the API that served it and the request context the gateway resolved.
_ANSWER = (
    '{"api": "%s", "domainName": "$context.domainName", "domainPrefix": "$context.domainPrefix",'
    ' "path": "$context.path", "resourcePath": "$context.resourcePath", "stage": "$context.stage"}'
)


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
        name=ctx.unique_name("sim2real-behav-cd-"), endpointConfiguration={"types": ["REGIONAL"]},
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


def _https_get(ctx, gateway_host, server_name, path):
    """(status, lower-cased headers, body) of one GET to the published gateway host with
    ``server_name`` as SNI and Host, or the transport error's text when no HTTP answer came."""
    url = urlsplit(ctx.endpoint_url(gateway_host))
    tls = ssl.create_default_context()
    # The domain presents a self-signed certificate this check imported; the routing is graded.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((url.hostname, url.port or 443), timeout=15) as raw:
            with tls.wrap_socket(raw, server_hostname=server_name) as conn:
                conn.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: {server_name}\r\nAccept: application/json\r\n"
                    "Connection: close\r\n\r\n".encode()
                )
                data = b""
                while chunk := conn.recv(8192):
                    data += chunk
    except (OSError, ssl.SSLError) as exc:
        return f"{type(exc).__name__}: {exc}"
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ")
    if len(status) < 2 or not status[1].isdigit():
        return None
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        headers[name.strip().lower().decode()] = value.strip().decode()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        joined, rest = b"", body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            joined, rest = joined + rest[:size], rest[size + 2:]
        body = joined
    return int(status[1]), headers, body.decode(errors="replace")


def _until_served(ctx, gateway_host, server_name, path, want_status):
    """Poll one path until it answers want_status; the new name and its mapping reach DNS and
    the edge asynchronously."""
    deadline = time.monotonic() + 1200
    last = None
    while time.monotonic() < deadline:
        last = _https_get(ctx, gateway_host, server_name, path)
        if isinstance(last, tuple) and last[0] == want_status:
            return last
        time.sleep(2)
    raise AssertionError(f"GET {path} on the custom domain never answered {want_status}; last {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REGIONAL REST custom domain routes the empty base path to one API and ``v2`` to another
    at runtime, answers an unmapped path with 403 Missing Authentication Token, and resolves
    $context.domainName and domainPrefix to the custom name, not the execute-api host.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-custom-domains.html
    """
    apigw, acm = ctx.client("apigateway"), ctx.client("acm")
    prefix = ctx.unique_name("sim2real-cd-")
    domain = f"{prefix}.example.com"
    assert len(domain) <= 64, f"a certificate's first name is capped at 64 chars; {domain!r}"

    api_a = _mock_api(ctx, apigw, "A")
    api_b = _mock_api(ctx, apigw, "B")

    cert_pem, key_pem = _certificate_for(domain)
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=_TAG_LIST)[
        "CertificateArn"
    ]
    ctx.on_cleanup(lambda: _release_certificate(acm, cert_arn))
    _patient(lambda: apigw.create_domain_name(
        domainName=domain, regionalCertificateArn=cert_arn, securityPolicy="TLS_1_2",
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
    ))
    ctx.on_cleanup(_teardown(
        lambda: _patient(lambda: apigw.delete_domain_name(domainName=domain)), "NotFoundException"
    ))
    apigw.create_base_path_mapping(domainName=domain, restApiId=api_a, stage="live")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_base_path_mapping(domainName=domain, basePath="(none)"),
        "NotFoundException",
    ))
    apigw.create_base_path_mapping(domainName=domain, basePath="v2", restApiId=api_b, stage="live")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_base_path_mapping(domainName=domain, basePath="v2"),
        "NotFoundException",
    ))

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

    status, _, body = _until_served(ctx, gateway_host, domain, "/x", 200)
    assert json.loads(body) == {
        "api": "A", "domainName": domain, "domainPrefix": prefix, "path": "/x",
        "resourcePath": "/x", "stage": "live",
    }, f"the empty base path must reach API A with the custom name in $context, got {body!r}"

    status, _, body = _until_served(ctx, gateway_host, domain, "/v2/x", 200)
    assert json.loads(body) == {
        "api": "B", "domainName": domain, "domainPrefix": prefix, "path": "/v2/x",
        "resourcePath": "/x", "stage": "live",
    }, f"base path v2 must reach API B at its /x resource, got {body!r}"

    # /v3 is no mapping, so it falls to the empty base path, where API A has no /v3 resource.
    answer = _https_get(ctx, gateway_host, domain, "/v3/x")
    assert isinstance(answer, tuple), f"GET /v3/x on the custom domain got no HTTP answer: {answer!r}"
    status, headers, body = answer
    got = (status, headers.get("x-amzn-errortype"), body)
    want = (403, "MissingAuthenticationTokenException", '{"message":"Missing Authentication Token"}\n')
    assert got == want, f"an unmapped path on the custom domain answered {got!r}, expected {want!r}"

    # Twin: the same API on its own execute-api address reports that address, not the custom name.
    stage_url = ctx.api_url(api_a, "live").rstrip("/")
    reply = requests.get(f"{stage_url}/x", verify=ctx.http_verify, timeout=15)
    served = (reply.status_code, reply.json())
    host = urlsplit(stage_url).hostname
    assert (served[0], served[1]["api"], served[1]["domainName"]) == (200, "A", host), (
        f"the execute-api address must report its own host as $context.domainName, got {served!r}"
    )

    mappings = sorted(
        (m["basePath"], m["restApiId"], m["stage"])
        for m in apigw.get_base_path_mappings(domainName=domain)["items"]
    )
    assert mappings == sorted([("(none)", api_a, "live"), ("v2", api_b, "live")]), (
        f"the domain must hold exactly the two mappings it serves, got {len(mappings)}: "
        f"{[m[0] for m in mappings]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
