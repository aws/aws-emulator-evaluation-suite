"""http-api-multilevel-api-mapping-key-strips-prefix."""
from __future__ import annotations

import datetime
import io
import json
import socket
import ssl
import time
import zipfile
from urllib.parse import urlsplit

import requests
from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "http-api-multilevel-api-mapping-key-strips-prefix"
GROUP = "custom-domain"
SERVICES = ["acm", "apigatewayv2"]

_TAGS = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_MAPPING_KEY = "orders/v1"

# Echo the parts of the payload 2.0 event the mapping shapes.
_HANDLER = """
import json
def handler(event, context):
    rc = event.get("requestContext", {})
    seen = {"rawPath": event.get("rawPath"), "routeKey": event.get("routeKey"),
            "httpPath": rc.get("http", {}).get("path"), "domainName": rc.get("domainName"),
            "pathParameters": event.get("pathParameters")}
    return {"statusCode": 200, "headers": {"content-type": "application/json"},
            "body": json.dumps(seen)}
"""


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
    """fn() retried only while the API answers TooManyRequestsException, bounded."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(pause_s * (attempt + 1))
    raise AssertionError("unreachable")


def _reap_log_group(logs, name, *, reads=3, interval_s=2.0, budget_s=180.0):
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _echo_function(ctx):
    """A Lambda that echoes the event fields above; returns its ARN."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-behav-echo-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAG_LIST)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="logs"), "NoSuchEntity"
    ))
    name = ctx.unique_name("sim2real-behav-echo-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    deadline = time.monotonic() + 60
    backoff = 1.0
    while True:  # a new role becomes assumable by Lambda only after IAM propagation
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags=_TAGS,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                time.monotonic() >= deadline
            ):
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 3)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return name, arn


def _certificate_for(name):
    """A self-signed RSA-2048 certificate and key for ``name``, as PEM bytes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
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


def _https_get(ctx, gateway_host, server_name, path):
    """(status, body) of one GET to the published gateway host with ``server_name`` as SNI and
    Host, or None when no HTTP answer came back."""
    url = urlsplit(ctx.endpoint_url(gateway_host))
    tls = ssl.create_default_context()
    # The domain presents a self-signed certificate this check imported; the routing is graded.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((url.hostname, url.port or 443), timeout=15) as raw:
            with tls.wrap_socket(raw, server_hostname=server_name) as conn:
                conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {server_name}\r\n"
                             "Connection: close\r\n\r\n".encode())
                data = b""
                while chunk := conn.recv(8192):
                    data += chunk
    except (OSError, ssl.SSLError):
        return None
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A two-segment API mapping key ``orders/v1`` serves the HTTP API under that prefix with
    the prefix stripped from the payload 2.0 rawPath; a path matching no mapping answers 403
    Forbidden (not the 404 a route miss gives).

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-mappings.html
    """
    agw, acm, lam = ctx.client("apigatewayv2"), ctx.client("acm"), ctx.client("lambda")
    fn_name, fn_arn = _echo_function(ctx)

    api = agw.create_api(Name=ctx.unique_name("sim2real-behav-mlm-"), ProtocolType="HTTP",
                         Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                   IntegrationUri=fn_arn, PayloadFormatVersion="2.0")
    agw.create_route(ApiId=api_id, RouteKey="GET /items/{id}",
                     Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    lam.add_permission(FunctionName=fn_name, StatementId="http-api", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")

    domain = ctx.unique_name("sim2real-mlm-") + ".example.com"
    cert_pem, key_pem = _certificate_for(domain)
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem,
                                      Tags=_TAG_LIST)["CertificateArn"]
    ctx.on_cleanup(lambda: _release_certificate(acm, cert_arn))
    _patient(lambda: agw.create_domain_name(DomainName=domain, Tags=_TAGS, DomainNameConfigurations=[
        {"CertificateArn": cert_arn, "EndpointType": "REGIONAL", "SecurityPolicy": "TLS_1_2"}]))
    ctx.on_cleanup(_teardown(lambda: _patient(lambda: agw.delete_domain_name(DomainName=domain)),
                             "NotFoundException"))
    mapping = agw.create_api_mapping(DomainName=domain, ApiId=api_id, Stage="$default",
                                     ApiMappingKey=_MAPPING_KEY)
    ctx.on_cleanup(_teardown(
        lambda: agw.delete_api_mapping(DomainName=domain, ApiMappingId=mapping["ApiMappingId"]),
        "NotFoundException",
    ))
    assert mapping["ApiMappingKey"] == _MAPPING_KEY, f"the mapping key came back {mapping!r}"

    deadline = time.monotonic() + 420
    backoff = 1.0
    while True:
        config = agw.get_domain_name(DomainName=domain)["DomainNameConfigurations"][0]
        if config.get("DomainNameStatus") == "AVAILABLE":
            break
        assert time.monotonic() < deadline, f"the domain never became AVAILABLE: {config!r}"
        time.sleep(backoff)
        backoff = min(backoff * 2, 5)
    gateway_host = config["ApiGatewayDomainName"]

    deadline = time.monotonic() + 1200
    answer = None
    while time.monotonic() < deadline:
        answer = _https_get(ctx, gateway_host, domain, "/orders/v1/items/7")
        if answer is not None and answer[0] == 200:
            break
        time.sleep(2)
    assert answer is not None and answer[0] == 200, f"the mapped path never served: {answer!r}"
    assert json.loads(answer[1]) == {
        "rawPath": "/items/7", "routeKey": "GET /items/{id}", "httpPath": "/items/7",
        "domainName": domain, "pathParameters": {"id": "7"},
    }, f"the mapped request must reach the route with the key stripped, got {answer[1]!r}"

    for partial in ("/orders/items/7", "/orders"):
        got = _https_get(ctx, gateway_host, domain, partial)
        assert got == (403, '{"message":"Forbidden"}'), (
            f"GET {partial} matches no mapping and must answer 403 Forbidden, got {got!r}"
        )

    # A path that extends the key's last segment is answered as a route miss, not a mapping miss.
    extended = _https_get(ctx, gateway_host, domain, "/orders/v1x/items/7")
    assert extended == (404, '{"message":"Not Found"}'), (
        f"GET /orders/v1x/items/7 must answer 404 Not Found, got {extended!r}"
    )
    miss = _https_get(ctx, gateway_host, domain, "/orders/v1/nothing")
    assert miss == (404, '{"message":"Not Found"}'), (
        f"a mapped prefix with no matching route must answer 404 Not Found, got {miss!r}"
    )

    # Twin: the API's own endpoint has no prefix to strip, and reports its own host.
    direct = requests.get(f"{ctx.stage_url(api['ApiEndpoint'], '$default')}/items/7",
                          verify=ctx.http_verify, timeout=15)
    seen = direct.json()
    assert (direct.status_code, seen["rawPath"], seen["domainName"]) == (
        200, "/items/7", urlsplit(api["ApiEndpoint"]).hostname,
    ), f"the API's own endpoint answered {direct.status_code} {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
