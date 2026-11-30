"""payload-1-0-path-through-a-custom-domain-keeps-the-api-mapping."""
from __future__ import annotations

import io
import json
import socket
import ssl
import time
import zipfile
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payload-1-0-path-through-a-custom-domain-keeps-the-api-mapping"
GROUP = "custom-domain"
SERVICES = ['acm', 'apigatewayv2']

TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}
TAGS_KV = [{"Key": k, "Value": v} for k, v in TAGS.items()]

#: Bounded wait for a route, stage or log record to become observable.
_CONVERGE_WAIT_S = 60

_ECHO_CODE = """
import json
def lambda_handler(event, context):
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"}, "body": json.dumps(event)}
"""


def _tolerant(fn, code):
    """Teardown that tolerates exactly the service's own not-found code."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != code:
                raise
    return run_it


def _create_role(ctx, services, actions=()):
    """A role the given service principals assume, with logs (and ``actions``) allowed."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": list(services)}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                          Path="/sim2real/", Tags=TAGS_KV)["Role"]["Arn"]

    def _cleanup_role():
        try:
            for pn in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role_name, PolicyName=pn)
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_role)
    statements = [{"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                                  "logs:PutLogEvents"], "Resource": "*"}]
    if actions:
        statements.append({"Effect": "Allow", "Action": list(actions), "Resource": "*"})
    iam.put_role_policy(RoleName=role_name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return arn


def _delete_lambda_log_group(ctx, function_name):
    """Delete the log group Lambda creates on a function's first log line; none is fine."""
    try:
        ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{function_name}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _create_lambda(ctx, handler_code):
    """A python Lambda the gateway may invoke; returns {name, arn}."""
    role_arn = _create_role(ctx, ["lambda.amazonaws.com"])
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-behav-fn-")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", handler_code)
    kwargs = {"FunctionName": name, "Runtime": "python3.12", "Role": role_arn,
              "Handler": "lambda_function.lambda_handler", "Code": {"ZipFile": buf.getvalue()},
              "Timeout": 30, "MemorySize": 128, "Tags": dict(TAGS)}
    ctx.on_cleanup(lambda: _delete_lambda_log_group(ctx, name))
    deadline = time.monotonic() + 40  # a new role is assumable after IAM propagation
    while True:
        try:
            arn = lam.create_function(**kwargs)["FunctionArn"]
            break
        except ClientError as exc:
            if "cannot be assumed" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(_tolerant(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 60
    while lam.get_function_configuration(FunctionName=name).get("State") != "Active":
        if time.monotonic() >= deadline:
            raise AssertionError(f"lambda {name} not Active within 60s")
        time.sleep(2)
    lam.add_permission(FunctionName=name, StatementId="apigw-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:*/*")
    return {"name": name, "arn": arn}


def _create_http_api(ctx, **extra):
    agw = ctx.client("apigatewayv2")
    api_id = agw.create_api(Name=ctx.unique_name("sim2real-behav-httpapi-"), ProtocolType="HTTP",
                            Tags=TAGS, **extra)["ApiId"]
    ctx.on_cleanup(_tolerant(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    return api_id


def _lambda_api(ctx, fn_arn, route_keys, payload="2.0", **stage):
    """An HTTP API whose routes proxy to ``fn_arn``, on an auto-deployed $default stage."""
    agw = ctx.client("apigatewayv2")
    api_id = _create_http_api(ctx)
    integ = agw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=fn_arn,
                                   IntegrationMethod="POST", PayloadFormatVersion=payload)
    for key in route_keys:
        agw.create_route(ApiId=api_id, RouteKey=key,
                         Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, **stage)
    return api_id


def _self_signed_cert(domain):
    import os as _os
    import subprocess
    import tempfile

    from fidelity_tests_runner import require_tools

    require_tools("openssl")
    with tempfile.TemporaryDirectory() as d:
        key_path, cert_path = _os.path.join(d, "key.pem"), _os.path.join(d, "cert.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-days", "365", "-nodes",
                        "-keyout", key_path, "-out", cert_path, "-subj", f"/CN={domain}"],
                       check=True, capture_output=True)
        with open(key_path, "rb") as f:
            key = f.read()
        with open(cert_path, "rb") as f:
            cert = f.read()
    return cert, key


def _delete_cert_when_unused(acm, cert_arn):
    """DeleteCertificate is ResourceInUseException while the domain's release propagates."""
    deadline = time.monotonic() + 420
    while True:
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or time.monotonic() >= deadline:
                raise
            time.sleep(10)


def _custom_domain(ctx, api_id, stage, mapping_key):
    """A REGIONAL custom domain mapping ``mapping_key`` to the stage; returns (domain, its gateway host)."""
    agw, acm = ctx.client("apigatewayv2"), ctx.client("acm")
    domain = ctx.unique_name("sim2real-behav-") + ".example.com"
    cert, key = _self_signed_cert(domain)
    cert_arn = acm.import_certificate(Certificate=cert, PrivateKey=key, Tags=TAGS_KV)["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_cert_when_unused(acm, cert_arn))
    agw.create_domain_name(DomainName=domain, Tags=TAGS, DomainNameConfigurations=[
        {"CertificateArn": cert_arn, "EndpointType": "REGIONAL"}])
    ctx.on_cleanup(lambda: agw.delete_domain_name(DomainName=domain))
    mapping_id = agw.create_api_mapping(ApiId=api_id, DomainName=domain, Stage=stage,
                                        ApiMappingKey=mapping_key)["ApiMappingId"]
    ctx.on_cleanup(lambda: agw.delete_api_mapping(ApiMappingId=mapping_id, DomainName=domain))
    deadline = time.monotonic() + 420
    while True:
        config = agw.get_domain_name(DomainName=domain)["DomainNameConfigurations"][0]
        if config.get("DomainNameStatus") == "AVAILABLE":
            return domain, config["ApiGatewayDomainName"]
        if time.monotonic() >= deadline:
            raise AssertionError(f"domain {domain} not AVAILABLE within 420s: {config!r}")
        time.sleep(2)


def _get_on_domain(ctx, gateway_host, domain, path):
    """(status, body) of one GET to the domain's gateway host with ``domain`` as SNI and Host,
    or None when no server answered; the self-signed certificate is not verified."""
    url = urlsplit(ctx.endpoint_url(gateway_host))
    port = url.port or 443
    try:
        conn = socket.create_connection((url.hostname, port), timeout=15)
        conn = ssl._create_unverified_context().wrap_socket(conn, server_hostname=domain)
        with conn:
            conn.settimeout(15)
            conn.sendall(f"GET {path} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while chunk := conn.recv(4096):
                data += chunk
    except (OSError, ssl.SSLError):
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    parts = head.split(b"\r\n", 1)[0].split(b" ")
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    if b"transfer-encoding: chunked" in head.lower():
        out, rest = b"", body
        while rest:
            size_line, _, rest = rest.partition(b"\r\n")
            size = int(size_line.split(b";")[0] or b"0", 16)
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        body = out
    return int(parts[1]), body.decode(errors="replace")


def _poll_domain(ctx, gateway_host, domain, path):
    deadline = time.monotonic() + 600
    last = None
    while time.monotonic() < deadline:
        last = _get_on_domain(ctx, gateway_host, domain, path)
        if last is not None and last[0] == 200:
            return last[1]
        time.sleep(2)
    raise AssertionError(f"GET {path} on {domain} never answered 200; last {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Through a custom domain's multi-level API mapping, a payload 1.0 event's ``path`` is the
    client's path including the mapping key, while ``resource`` is the matched route."""
    fn = _create_lambda(ctx, _ECHO_CODE)
    api_id = _lambda_api(ctx, fn["arn"], ["GET /orders/{id}"], payload="1.0")
    domain, gateway_host = _custom_domain(ctx, api_id, "$default", "v1/shop")
    event = json.loads(_poll_domain(ctx, gateway_host, domain, "/v1/shop/orders/9"))
    assert event.get("resource") == "/orders/{id}", f"resource: {event.get('resource')!r}"
    assert event.get("pathParameters") == {"id": "9"}, f"pathParameters: {event.get('pathParameters')!r}"
    assert event.get("path") == "/v1/shop/orders/9", (
        f"path must carry the API mapping v1/shop, got {event.get('path')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
