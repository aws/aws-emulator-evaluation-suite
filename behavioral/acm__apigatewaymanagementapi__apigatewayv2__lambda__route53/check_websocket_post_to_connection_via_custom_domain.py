"""websocket-post-to-connection-via-custom-domain."""
from __future__ import annotations

import io
import json
import random
import socket
import ssl
import time
import zipfile
from urllib.parse import quote, urlsplit

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-post-to-connection-via-custom-domain"
GROUP = "custom-domain"
SERVICES = ["acm", "apigatewaymanagementapi", "apigatewayv2", "lambda", "route53"]

_TAGS = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
# The answers AWS returns: (status, x-amzn-ErrorType, body).
_POSTED = (200, None, "")

_RESOLVED: dict[str, str] = {}

# $connect accepts every client; any frame is answered with the caller's own connection id.
_HANDLER = """
import json
def handler(event, context):
    rc = event["requestContext"]
    if rc["routeKey"] == "$connect":
        return {"statusCode": 200}
    return {"statusCode": 200, "body": json.dumps({"id": rc["connectionId"]})}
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


def _dns_baseline(route53):
    """(apex, hosted zone id) of the public zone carrying the DNS baseline tag; fails without one."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            tagged = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _BASELINE_TAG in tagged["ResourceTagSet"]["Tags"]:
                return zone["Name"].rstrip("."), zone_id
    raise AssertionError("no public hosted zone carries the DNS baseline tag")


def _release_certificate(acm, arn, budget_s=420.0):
    """Delete the certificate once the deleted domain no longer holds it; raises past the bound."""
    deadline = time.monotonic() + budget_s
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


def _public_certificate(ctx, acm, route53, zone_id, name):
    """A DNS-validated ACM certificate for ``name``; its validation record is removed at the end."""
    arn = acm.request_certificate(DomainName=name, ValidationMethod="DNS",
                                  Tags=_TAG_LIST)["CertificateArn"]
    ctx.on_cleanup(lambda: _release_certificate(acm, arn))
    deadline = time.monotonic() + 120
    record = None
    while record is None:
        options = acm.describe_certificate(CertificateArn=arn)["Certificate"].get(
            "DomainValidationOptions", [])
        record = options[0].get("ResourceRecord") if options else None
        if record is None:
            assert time.monotonic() < deadline, "ACM never published the validation record"
            time.sleep(2)
    rrset = {"Name": record["Name"], "Type": record["Type"], "TTL": 60,
             "ResourceRecords": [{"Value": record["Value"]}]}
    route53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={
        "Changes": [{"Action": "UPSERT", "ResourceRecordSet": rrset}]})
    ctx.on_cleanup(_teardown(lambda: route53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE",
                                                         "ResourceRecordSet": rrset}]}),
        "InvalidChangeBatch"))
    deadline = time.monotonic() + 600
    backoff = 1.0
    while True:
        status = acm.describe_certificate(CertificateArn=arn)["Certificate"]["Status"]
        if status == "ISSUED":
            return arn
        assert status == "PENDING_VALIDATION" and time.monotonic() < deadline, (
            f"the certificate for the domain ended {status!r} instead of ISSUED"
        )
        time.sleep(backoff)
        backoff = min(backoff * 2, 10)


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


def _socket_function(ctx):
    """A Lambda answering the socket routes as _HANDLER does; returns (name, ARN)."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-behav-wsfn-")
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
    name = ctx.unique_name("sim2real-behav-wsfn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    deadline = time.monotonic() + 300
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


def _socket_api(ctx, v2, fn_name, fn_arn):
    """A WebSocket API whose $connect and $default routes both invoke the function, on stage live."""
    api = v2.create_api(Name=ctx.unique_name("sim2real-behav-wscd-"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    integ = v2.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=fn_arn)["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integ}")
    route = v2.create_route(ApiId=api_id, RouteKey="$default", Target=f"integrations/{integ}",
                            RouteResponseSelectionExpression="$default")["RouteId"]
    v2.create_route_response(ApiId=api_id, RouteId=route, RouteResponseKey="$default")
    ctx.client("lambda").add_permission(
        FunctionName=fn_name, StatementId="websocket", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    deployment = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    v2.create_stage(ApiId=api_id, StageName="live", DeploymentId=deployment, Tags=_TAGS)
    return api_id, api["ApiEndpoint"]


def _tls(ctx, host, server_name):
    """A TLS socket to ``host`` (through the run's endpoint mapping) presenting ``server_name``."""
    url = urlsplit(ctx.endpoint_url(host))
    port = url.port or 443
    # A new name resolves to front ends that learn it at different times, and can fail a
    # lookup; the address that served the upgrade is kept for every later request.
    address = _RESOLVED.get(url.hostname) or random.choice(sorted({
        info[4][0] for info in socket.getaddrinfo(url.hostname, port, type=socket.SOCK_STREAM)}))
    raw = socket.create_connection((address, port), timeout=20)
    tls = ssl.create_default_context()
    # Delivery is graded, not the certificate chain, which differs where the run's endpoint does.
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    return tls.wrap_socket(raw, server_hostname=server_name)


def _open(ctx, host, server_name, path):
    """(client, None) for a WebSocket upgraded at ``path`` on ``host`` with ``server_name`` as SNI
    and Host, or (None, error text) while the upgrade is refused or the name does not resolve."""
    import websocket

    try:
        conn = _tls(ctx, host, server_name)
        # tls: the name is carried as SNI and Host on a socket opened through ctx.endpoint_url
        ws = websocket.create_connection(f"wss://{server_name}{path}", socket=conn, timeout=20)
    except (websocket.WebSocketException, OSError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    _RESOLVED[urlsplit(ctx.endpoint_url(host)).hostname] = conn.getpeername()[0]
    ctx.on_cleanup(ws.close)
    return ws, None


def _open_patiently(ctx, host, server_name, path, budget_s):
    """_open() retried until it upgrades; a new domain name reaches DNS asynchronously."""
    deadline = time.monotonic() + budget_s
    backoff = 1.0
    while True:
        ws, why = _open(ctx, host, server_name, path)
        if ws is not None:
            return ws
        # tls: the message only names the address whose upgrade failed
        assert time.monotonic() < deadline, f"wss://{server_name}{path} never upgraded: {why}"
        time.sleep(backoff)
        backoff = min(backoff * 2, 5)


def _next_text(ws, timeout_s=30.0):
    """The next text frame's payload; fails when none arrives in time."""
    import websocket

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            opcode, payload = ws.recv_data(control_frame=True)
        except websocket.WebSocketTimeoutException:
            break
        if opcode == websocket.ABNF.OPCODE_TEXT:
            return payload.decode()
    raise AssertionError(f"no text frame arrived within {timeout_s:.0f}s")


def _whoami(ws):
    ws.send(json.dumps({"action": "whoami"}))
    return json.loads(_next_text(ws))["id"]


def _signed_post(ctx, host, server_name, path, body):
    """(status, x-amzn-ErrorType, body) of a SigV4-signed POST of ``body`` to ``path`` sent to
    ``host`` with ``server_name`` as SNI and Host."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's environment carried no key pair to sign with"
    # tls: the URL names the signed Host; the request goes over a socket from ctx.endpoint_url
    req = AWSRequest(method="POST", url=f"https://{server_name}{path}", data=body,
                     headers={"Host": server_name})
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(req)
    lines = "".join(f"{k}: {v}\r\n" for k, v in req.headers.items())
    with _tls(ctx, host, server_name) as conn:
        conn.sendall(f"POST {path} HTTP/1.1\r\n{lines}Content-Length: {len(body)}\r\n"
                     "Connection: close\r\n\r\n".encode() + body)
        data = b""
        while chunk := conn.recv(8192):
            data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    headers = {k.strip().lower(): v.strip() for k, _, v in (h.partition(":") for h in lines[1:])}
    return int(lines[0].split(" ")[1]), headers.get("x-amzn-errortype"), rest.decode(errors="replace")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e",
      "dp:endpoint", "plane:data", "requires:dns-baseline")
def run(ctx) -> None:
    """A signed POST to /@connections/{id} on a custom domain mapped to a WebSocket stage with an
    empty key delivers the payload as a frame on the open socket, as the stage's own management
    endpoint does.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-how-to-call-websocket-api-connections.html
    """
    v2, acm, route53 = ctx.client("apigatewayv2"), ctx.client("acm"), ctx.client("route53")
    apex, zone_id = _dns_baseline(route53)
    fn_name, fn_arn = _socket_function(ctx)
    api_id, api_endpoint = _socket_api(ctx, v2, fn_name, fn_arn)

    # The stage's own endpoint upgrades first, so a setup fault shows before the domain wait.
    stage = urlsplit(ctx.stage_url(api_endpoint, "live"))
    direct = _open_patiently(ctx, stage.hostname, stage.hostname, stage.path or "/", 120)
    assert _whoami(direct), "the stage's own endpoint answered no connection id"

    domain = f"{ctx.unique_name('wscd-')}.{apex}"
    cert_arn = _public_certificate(ctx, acm, route53, zone_id, domain)
    _patient(lambda: v2.create_domain_name(DomainName=domain, Tags=_TAGS, DomainNameConfigurations=[
        {"CertificateArn": cert_arn, "EndpointType": "REGIONAL", "SecurityPolicy": "TLS_1_2"}]))
    ctx.on_cleanup(_teardown(lambda: _patient(lambda: v2.delete_domain_name(DomainName=domain)),
                             "NotFoundException"))
    mapping = v2.create_api_mapping(DomainName=domain, ApiId=api_id, Stage="live",
                                    ApiMappingKey="")
    ctx.on_cleanup(_teardown(
        lambda: v2.delete_api_mapping(DomainName=domain, ApiMappingId=mapping["ApiMappingId"]),
        "NotFoundException",
    ))
    deadline = time.monotonic() + 420
    backoff = 1.0
    while True:
        config = v2.get_domain_name(DomainName=domain)["DomainNameConfigurations"][0]
        if config.get("DomainNameStatus") == "AVAILABLE":
            break
        assert time.monotonic() < deadline, f"the domain never became AVAILABLE: {config!r}"
        time.sleep(backoff)
        backoff = min(backoff * 2, 5)
    gateway_host = config["ApiGatewayDomainName"]

    # A new domain can take many minutes to serve, longest in an account that has not held one.
    ws = _open_patiently(ctx, gateway_host, domain, "/", 1800)
    connection_id = _whoami(ws)
    path = f"/@connections/{quote(connection_id, safe='')}"
    posted = _signed_post(ctx, gateway_host, domain, path, b"via-domain")
    frame = _next_text(ws)
    assert (posted, frame) == (_POSTED, "via-domain"), (
        f"POST {path} on the custom domain answered {posted!r} and the socket received {frame!r}"
    )

    # Twin: the stage's management endpoint delivers to the same socket.
    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(api_endpoint, "live", management=True))
    mgmt.post_to_connection(ConnectionId=connection_id, Data=b"via-stage")
    assert _next_text(ws) == "via-stage", "the management endpoint's post never reached the socket"

    # The certificate stays bound to a deleted domain for minutes, longer than a teardown may
    # wait, so the name is released here; the registered teardowns then find it gone.
    v2.delete_api_mapping(DomainName=domain, ApiMappingId=mapping["ApiMappingId"])
    _patient(lambda: v2.delete_domain_name(DomainName=domain))
    _release_certificate(acm, cert_arn, budget_s=1500.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
