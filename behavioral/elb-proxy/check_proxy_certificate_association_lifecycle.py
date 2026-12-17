"""proxy-certificate-association-lifecycle."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "proxy-certificate-association-lifecycle"
GROUP = "certificates"
SERVICES = ["elb-proxy"]

_PROXY_ARN = re.compile(r"^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:[0-9]{12}:proxy/[a-zA-Z0-9-]+:[a-zA-Z0-9]+$")
_CERT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:certificate/[0-9a-f-]{36}$")
_CREATING = frozenset({"create-in-progress", "update-in-progress"})
_PROXY_WAIT_S = 1200.0
_TEARDOWN_WAIT_S = 600.0

_ENVOY_BOOTSTRAP = """\
admin:
  address:
    socket_address: {address: 127.0.0.1, port_value: 9901}
static_resources:
  listeners:
  - name: plain_listener
    address:
      socket_address: {address: 0.0.0.0, port_value: 8080}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: plain
          route_config:
            name: fixed_route
            virtual_hosts:
            - name: every_host
              domains: ["*"]
              routes:
              - match: {prefix: "/"}
                direct_response:
                  status: 200
                  body: {inline_string: "ok\\n"}
          http_filters:
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "elasticloadbalancing.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_LOGS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [
                "arn:*:logs:*:*:log-group:/aws/elb-proxy/*",
                "arn:*:logs:*:*:log-group:/aws/elb-proxy/*:log-stream:*",
            ],
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60.0))


def _self_signed(common_name: str) -> tuple[bytes, bytes]:
    """A PEM certificate and its PKCS#8 key for ``common_name``, valid for 30 days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _two_zones(ec2) -> list[str]:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"a proxy needs two Availability Zones; the Region offers {zones!r}"
    return zones[:2]


def _newest_version(proxy) -> str:
    versions, token = [], None
    while True:
        page = proxy.list_proxy_versions(type="envoy", **({"nextToken": token} if token else {}))
        versions += [v["version"] for v in page["items"] if v["type"] == "envoy"]
        token = page.get("nextToken")
        if not token:
            break
    assert versions, "ListProxyVersions returned no envoy version to create a proxy with"
    return max(versions, key=lambda v: tuple(int(p) for p in v.split(".")))


def _wait_proxy_active(ctx, proxy, arn: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, _PROXY_WAIT_S)
    for n in range(10_000):
        got = proxy.get_proxy(proxyIdentifier=arn)
        code = got["status"]["code"]
        if code == "active":
            return got
        if code not in _CREATING:
            raise AssertionError(
                f"proxy left creation as {code!r}, reasons {got['status'].get('reasons')!r}"
            )
        assert time.monotonic() < deadline, f"proxy still {code!r} when the wait ran out"
        time.sleep(min(15.0, 2.0 * 1.5**n))
    raise AssertionError("unreachable")


def _associations(proxy, arn: str) -> list[dict]:
    items, token = [], None
    while True:
        kwargs = {"proxyIdentifier": arn, **({"nextToken": token} if token else {})}
        page = proxy.list_certificate_associations(**kwargs)
        items += page["items"]
        token = page.get("nextToken")
        if not token:
            return items


def _poll_associations(ctx, proxy, arn: str, done, what: str) -> list[dict]:
    deadline = time.monotonic() + _cap(ctx, _PROXY_WAIT_S)
    for n in range(10_000):
        items = _associations(proxy, arn)
        if done(items):
            return items
        assert time.monotonic() < deadline, f"certificate associations never {what}: {items!r}"
        time.sleep(min(10.0, 2.0 * 1.5**n))
    raise AssertionError("unreachable")


def _proxy_code(proxy, arn: str) -> str:
    try:
        return proxy.get_proxy(proxyIdentifier=arn)["status"]["code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return "gone"


def _await_proxy(proxy, arn: str, deadline: float, waiting: tuple[str, ...]) -> str:
    """The proxy's status code once it is out of every state in ``waiting``."""
    for n in range(10_000):
        code = _proxy_code(proxy, arn)
        if code not in waiting:
            return code
        if time.monotonic() > deadline:
            raise AssertionError(f"proxy {arn} still {code!r} after {_TEARDOWN_WAIT_S}s of teardown")
        time.sleep(min(15.0, 2.0 * 1.5**n))
    raise AssertionError(f"proxy {arn} never left {waiting!r}")


def _delete_proxy(proxy, ec2, arn: str, vpc_id: str, state: dict) -> None:
    """Delete the proxy once it is out of any in-progress state; wait until it and its ENIs are gone."""
    deadline = time.monotonic() + _TEARDOWN_WAIT_S
    code = _await_proxy(proxy, arn, deadline, ("create-in-progress", "update-in-progress",
                                               "cancel-update-in-progress"))
    if code not in ("gone", "deleted", "delete-in-progress"):
        _teardown(lambda: proxy.delete_proxy(proxyIdentifier=arn), "ResourceNotFoundException")()
    code = _await_proxy(proxy, arn, deadline, ("active", "action-required", "create-failed",
                                               "delete-in-progress"))
    if code not in ("gone", "deleted"):
        raise AssertionError(f"proxy {arn} ended teardown as {code!r}")
    for n in range(10_000):
        enis = ec2.describe_network_interfaces(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
        left = [e["NetworkInterfaceId"] for e in enis["NetworkInterfaces"]]
        if not left:
            state["proxy_gone"] = True
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"proxy deleted but its interfaces remain in {vpc_id}: {left!r}")
        time.sleep(min(15.0, 2.0 * 1.5**n))
    raise AssertionError(f"interfaces in {vpc_id} never cleared")


def _network_step(state: dict, what: str, undo):
    """Remove one piece of the network only once the proxy placed in it is confirmed gone."""

    def run() -> None:
        if not state["proxy_gone"]:
            raise AssertionError(f"not deleting {what}: the proxy in it was not confirmed deleted")
        undo()

    return run


def _delete_certificate(acm, cert_arn: str) -> None:
    """Delete the certificate once nothing uses it; ACM releases the proxy's use after it is gone."""
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
        time.sleep(min(30, 2 ** attempt))


def _create_proxy(proxy, kwargs: dict) -> dict:
    """CreateProxy, retried while IAM has not yet propagated the new role to the service."""
    for attempt in range(8):
        try:
            return proxy.create_proxy(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "")
            unassumable = (err["Code"], text.startswith("Unable to assume role ")) == (
                "ValidationException", True) or (err["Code"], "iam:PassRole" in text) == (
                "AccessDeniedException", True)
            if not unassumable or attempt == 7:
                raise
        time.sleep(min(20.0, 2.0 * 2**attempt))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An imported ACM certificate associates with a proxy, lists as active with its ARN, and after
    disassociation leaves the proxy's association list empty again.
    """
    ec2, iam, acm = ctx.client("ec2"), ctx.client("iam"), ctx.client("acm")
    proxy = ctx.client("elb-proxy")
    name = ctx.unique_name("sim2real-elbp-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    state = {"proxy_gone": True}

    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=tag
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="proxy-logs", PolicyDocument=json.dumps(_LOGS))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="proxy-logs"),
                  "NoSuchEntity")
    )

    def tags_for(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": tag + [{"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.20.0.0/16", TagSpecifications=tags_for("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_network_step(state, vpc_id, _teardown(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")))
    subnet_ids = []
    for i, zone in enumerate(_two_zones(ec2)):
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.20.{i}.0/24", AvailabilityZone=zone,
            TagSpecifications=tags_for("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_network_step(state, sid, _teardown(
            lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")))
        subnet_ids.append(sid)
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real proxy group", VpcId=vpc_id,
        TagSpecifications=tags_for("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_network_step(state, sg_id, _teardown(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound")))

    cert_pem, key_pem = _self_signed(f"{name}.example.com")
    cert_arn = acm.import_certificate(Certificate=cert_pem, PrivateKey=key_pem, Tags=tag)[
        "CertificateArn"
    ]
    ctx.on_cleanup(lambda: _delete_certificate(acm, cert_arn))
    assert _CERT_ARN.match(cert_arn), f"ImportCertificate returned ARN {cert_arn!r}"

    created = _create_proxy(proxy, {
        "name": name,
        "type": "envoy",
        "proxyVersion": _newest_version(proxy),
        "roleArn": role["Arn"],
        "configuration": {"configurationFile": {"configurationBytes": _ENVOY_BOOTSTRAP.encode()}},
        "networkConfiguration": {
            "ipConfiguration": {
                "ipAddressingConfiguration": {"ipv4Addressability": "internal",
                                              "ipv6Addressability": "off"}
            },
            "vpcConfiguration": {
                "subnets": [{"subnetId": s} for s in subnet_ids],
                "securityGroups": [{"securityGroupId": sg_id}],
            },
        },
        "tags": {"sim2real": CHECK},
    })
    arn = created["arn"]
    state["proxy_gone"] = False
    ctx.on_cleanup(lambda: _delete_proxy(proxy, ec2, arn, vpc_id, state))
    assert _PROXY_ARN.match(arn), f"CreateProxy returned ARN {arn!r}"
    _wait_proxy_active(ctx, proxy, arn)

    before = _associations(proxy, arn)
    assert before == [], f"a new proxy already lists certificate associations: {before!r}"

    asked_at = datetime.datetime.now(datetime.timezone.utc)
    assoc = proxy.associate_certificate(proxyIdentifier=arn, certificateIdentifier=cert_arn)
    ctx.on_cleanup(_teardown(
        lambda: proxy.disassociate_certificate(proxyIdentifier=arn, certificateIdentifier=cert_arn),
        "ResourceNotFoundException"))
    started = assoc["certificateAssociation"]
    assert started["certificateArn"] == cert_arn, (
        f"AssociateCertificate echoed {started['certificateArn']!r}, not the imported certificate"
    )
    assert started["status"]["code"] == "associate-in-progress", (
        f"AssociateCertificate answered status {started['status']!r}"
    )

    active = _poll_associations(
        ctx, proxy, arn,
        lambda items: any(i["status"]["code"] != "associate-in-progress" for i in items),
        "left associate-in-progress",
    )
    assert [i["certificateArn"] for i in active] == [cert_arn], (
        f"the proxy lists {[i['certificateArn'] for i in active]!r}, expected only its certificate"
    )
    assert active[0]["status"]["code"] == "active", (
        f"the association settled as {active[0]['status']!r}, not active"
    )
    created_at = active[0].get("createdAt")
    assert isinstance(created_at, datetime.datetime), (
        f"an active association carries createdAt {created_at!r}"
    )
    # The association was made during this run; the slack allows for clock skew between hosts.
    skew = datetime.timedelta(minutes=5)
    read_at = datetime.datetime.now(datetime.timezone.utc)
    assert asked_at - skew <= created_at <= read_at + skew, (
        f"createdAt {created_at.isoformat()} falls outside the run's association window"
    )

    gone = proxy.disassociate_certificate(proxyIdentifier=arn, certificateIdentifier=cert_arn)
    ending = gone["certificateAssociation"]
    assert ending["certificateArn"] == cert_arn, (
        f"DisassociateCertificate echoed {ending['certificateArn']!r}, not the certificate"
    )
    assert ending["status"]["code"] == "disassociate-in-progress", (
        f"DisassociateCertificate answered status {ending['status']!r}"
    )
    after = _poll_associations(
        ctx, proxy, arn, lambda items: all(i["certificateArn"] != cert_arn for i in items),
        "dropped the disassociated certificate",
    )
    assert after == [], f"after disassociation the proxy still lists {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
