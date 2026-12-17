"""regional-custom-domain-cname-in-the-vpc-answers-the-execute-api-endpoint-addresses."""
from __future__ import annotations

import base64
import datetime
import io
import ipaddress
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "regional-custom-domain-cname-in-the-vpc-answers-the-execute-api-endpoint-addresses"
GROUP = "custom-domain-dns"
SERVICES = ["apigateway"]

# Forwards one DNS message over TCP to the given server and hands back the raw answer or the failure.
_FORWARDER = '''
import base64
import socket


def _read_exact(conn, count):
    data = b""
    while len(data) < count:
        piece = conn.recv(count - len(data))
        if not piece:
            raise ConnectionError("connection closed after %d of %d bytes" % (len(data), count))
        data += piece
    return data


def handler(event, context):
    try:
        message = base64.b64decode(event["message"])
        with socket.create_connection((event["resolver"], 53), timeout=6) as conn:
            conn.settimeout(6)
            conn.sendall(struct_len(message) + message)
            size = int.from_bytes(_read_exact(conn, 2), "big")
            answer = _read_exact(conn, size)
        return {"answer": base64.b64encode(answer).decode()}
    except Exception as exc:
        return {"failure": "%s: %s" % (type(exc).__name__, exc)}


def struct_len(message):
    return len(message).to_bytes(2, "big")
'''

_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
)
_ENI_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
_QTYPE_A = 1
_TAG = "custom-domain-dns"
_QTYPE_CNAME = 5


def _teardown(undo, *not_found):
    """A cleanup that treats only the resource's own not-found codes as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
                raise AssertionError(f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _wait_for(probe, ready, *, budget_s, label, pause=2.0):
    """Repeat ``probe``, backing off from ``pause`` to 15 s, until ``ready`` accepts its value."""
    stop = time.monotonic() + budget_s
    while True:
        seen = probe()
        if ready(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} not reached within {budget_s:.0f}s; last value {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _question(name):
    """A recursive single-question A query for ``name``."""
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.strip(".").split("."))
    return struct.pack(">6H", 0x5A17, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack(">2H", _QTYPE_A, 1)


def _name_at(msg, offset):
    """The dotted name at ``offset``, following compression pointers, and the offset after it."""
    labels, after, hops = [], None, 0
    while msg[offset]:
        if msg[offset] >= 0xC0:
            if after is None:
                after = offset + 2
            offset = ((msg[offset] & 0x3F) << 8) | msg[offset + 1]
            hops += 1
            assert hops < 64, "compression pointer loop in the DNS answer"
            continue
        labels.append(msg[offset + 1 : offset + 1 + msg[offset]].decode("ascii").lower())
        offset += msg[offset] + 1
    return ".".join(labels), (offset + 1 if after is None else after)


def _answer_chain(msg):
    """(RCODE, CNAME targets in answer order, sorted IPv4 addresses of the A records)."""
    flags, questions, answers = struct.unpack(">HHH", msg[2:8])
    offset = 12
    for _ in range(questions):
        offset = _name_at(msg, offset)[1] + 4
    aliases, found = [], []
    for _ in range(answers):
        offset = _name_at(msg, offset)[1]
        rtype, _rclass, _ttl, size = struct.unpack(">HHIH", msg[offset : offset + 10])
        offset += 10
        if rtype == _QTYPE_A:
            found.append(str(ipaddress.IPv4Address(msg[offset : offset + 4])))
        elif rtype == _QTYPE_CNAME:
            aliases.append(_name_at(msg, offset)[0])
        offset += size
    return flags & 0x000F, aliases, sorted(found)


def _forwarder_in_vpc(ctx, net):
    """A function placed in the network's subnets that forwards DNS messages; returns its name."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name()
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "purpose", "Value": _TAG}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_ENI_POLICY)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_ENI_POLICY), "NoSuchEntity")
    )

    function = ctx.unique_name()
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{function}"))
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("forwarder.py", _FORWARDER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=function,
                Runtime="python3.12",
                Handler="forwarder.handler",
                Role=role_arn,
                Code={"ZipFile": bundle.getvalue()},
                Timeout=30,
                VpcConfig={"SubnetIds": net.subnet_ids[:2], "SecurityGroupIds": [net.security_group_id]},
                Tags={"purpose": _TAG},
            )
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=function), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=function, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return function


def _resolve(ctx, function, resolver, name):
    """One A query for ``name`` sent to ``resolver`` from inside the VPC, logged as an exchange."""
    lam = ctx.client("lambda")
    message = _question(name)
    answer = None
    try:
        out = lam.invoke(
            FunctionName=function,
            Payload=json.dumps({"resolver": resolver, "message": base64.b64encode(message).decode()}).encode(),
        )
        body = json.loads(out["Payload"].read())
        assert not out.get("FunctionError"), f"forwarder raised: {body!r}"
        assert "answer" in body, f"no DNS answer from the VPC resolver: {body.get('failure')!r}"
        answer = base64.b64decode(body["answer"])
    finally:
        ctx.dns_exchange(message, answer, vantage="vpc", service="apigateway")
    return _answer_chain(answer)


def _execute_api_endpoint(ctx, ec2, net):
    """An execute-api interface endpoint with private DNS in two subnets; returns (id, ENI addresses)."""
    service = f"com.amazonaws.{ctx.region}.execute-api"
    zones = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"][0]["AvailabilityZones"]
    subnets = [net.subnets[zone] for zone in net.availability_zones if zone in zones][:2]
    assert len(subnets) == 2, f"only {len(subnets)} network subnet(s) lie in zones {zones!r} serving {service}"
    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=net.vpc_id,
        ServiceName=service,
        SubnetIds=subnets,
        SecurityGroupIds=[net.security_group_id],
        PrivateDnsEnabled=True,
        TagSpecifications=[
            {
                "ResourceType": "vpc-endpoint",
                "Tags": [
                    {"Key": "purpose", "Value": _TAG},
                    {"Key": "Name", "Value": ctx.unique_name()},
                ],
            }
        ],
    )["VpcEndpoint"]["VpcEndpointId"]

    def remove_endpoint():
        ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
        _wait_for(
            lambda: [
                e["State"]
                for e in ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}])[
                    "VpcEndpoints"
                ]
                if e["State"].lower() != "deleted"
            ],
            lambda states: not states,
            budget_s=600,
            label="endpoint deletion",
            pause=2,
        )

    ctx.on_cleanup(_teardown(remove_endpoint, "InvalidVpcEndpointId.NotFound"))
    endpoint = _wait_for(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0],
        lambda e: e["State"].lower() in ("available", "failed", "rejected"),
        budget_s=600,
        label="endpoint leaving pending",
        pause=2,
    )
    assert endpoint["State"].lower() == "available", f"endpoint state {endpoint['State']!r}"
    interfaces = ec2.describe_network_interfaces(NetworkInterfaceIds=endpoint["NetworkInterfaceIds"])[
        "NetworkInterfaces"
    ]
    return endpoint_id, sorted(i["PrivateIpAddress"] for i in interfaces)


def _self_signed(host):
    """A PEM certificate and key for ``host``, valid for two days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _drop_certificate(acm, arn):
    """Delete the certificate, waiting out the hold a just-deleted domain name keeps on it."""
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 30))


def _drop_domain(apigw, name):
    """Delete the custom domain name; its delete is rate-limited per account."""
    for attempt in range(10):
        try:
            apigw.delete_domain_name(domainName=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 30))


def _change_cname(r53, zone_id, action, name, target):
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": name,
                        "Type": "CNAME",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": target}],
                    },
                }
            ]
        },
    )["ChangeInfo"]["Id"]
    _wait_for(
        lambda: r53.get_change(Id=change)["ChangeInfo"]["Status"],
        lambda status: status == "INSYNC",
        budget_s=180,
        label=f"record change {action}",
        pause=2,
    )


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Inside a VPC whose execute-api endpoint has private DNS, a Regional custom domain held as a
    CNAME follows its regional name to the endpoint's private addresses, not the Regional endpoint.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-regional-api-custom-domain-create.html
    """
    ec2, apigw, acm, r53 = ctx.client("ec2"), ctx.client("apigateway"), ctx.client("acm"), ctx.client("route53")
    net = ctx.network()
    resolver = str(ipaddress.ip_network(net.cidr).network_address + 2)
    function = _forwarder_in_vpc(ctx, net)

    zone_name = f"{ctx.unique_name().lower()}.example.test"
    host = f"api.{zone_name}"
    cert_pem, key_pem = _self_signed(host)
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "purpose", "Value": _TAG}]
    )["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_certificate(acm, cert_arn), "ResourceNotFoundException"))

    domain = apigw.create_domain_name(
        domainName=host,
        regionalCertificateArn=cert_arn,
        endpointConfiguration={"types": ["REGIONAL"]},
        securityPolicy="TLS_1_2",
        tags={"purpose": _TAG},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_domain(apigw, host), "NotFoundException"))
    regional_name = domain["regionalDomainName"].rstrip(".").lower()
    assert apigw.get_domain_name(domainName=host)["regionalDomainName"].rstrip(".").lower() == regional_name

    zone_id = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name(),
        VPC={"VPCRegion": ctx.region, "VPCId": net.vpc_id},
        HostedZoneConfig={"Comment": "custom domain resolution", "PrivateZone": True},
    )["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    _change_cname(r53, zone_id, "CREATE", host, regional_name)
    ctx.on_cleanup(
        _teardown(lambda: _change_cname(r53, zone_id, "DELETE", host, regional_name), "InvalidChangeBatch")
    )

    # Before any endpoint exists, the CNAME's target answers from the Regional endpoint's public addresses.
    cidr = ipaddress.ip_network(net.cidr)
    before = _wait_for(
        lambda: _resolve(ctx, function, resolver, host),
        lambda got: got[0] == 0 and got[2],
        budget_s=180,
        label="the custom domain answering through its CNAME",
        pause=2,
    )
    assert before[1] == [regional_name], f"CNAME chain {before[1]!r}, expected only the regional name"
    assert not any(ipaddress.ip_address(a) in cidr for a in before[2]), f"answer {before[2]!r} inside {net.cidr}"

    endpoint_id, addresses = _execute_api_endpoint(ctx, ec2, net)
    assert len(addresses) == 2, f"endpoint {endpoint_id!r} has {len(addresses)} interface address(es)"

    rcode, chain, answered = _wait_for(
        lambda: _resolve(ctx, function, resolver, host),
        lambda got: got[0] == 0 and got[2] == addresses,
        budget_s=300,
        label=f"the custom domain answering the endpoint addresses {addresses!r}",
        pause=2,
    )
    assert rcode == 0, f"RCODE {rcode!r} for the custom domain"
    assert chain == [regional_name], f"CNAME chain {chain!r}, expected only the regional name"
    assert answered == addresses, f"custom domain answered {answered!r}, endpoint holds {addresses!r}"
    assert not set(answered) & set(before[2]), f"answers {answered!r} overlap the Regional addresses {before[2]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
