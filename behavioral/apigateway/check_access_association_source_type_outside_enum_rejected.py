"""access-association-source-type-outside-enum-rejected."""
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

CHECK = "access-association-source-type-outside-enum-rejected"
GROUP = "error-semantics"
SERVICES = ["apigateway"]

_TAG = "sim2real"


def _throttle_bounded(fn, attempts: int = 6):
    """Run ``fn``, backing off on API Gateway's per-account throttle; any other error raises."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


def _refused(fn, on_accept):
    """``(code, message)`` of the refusal ``fn`` raises; an acceptance is undone and fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    on_accept(result)
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _wait_gone(read, not_found: str, what: str, budget_s: float = 240.0) -> None:
    """Poll ``read()`` until it raises ``not_found``; raise if ``what`` outlives ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still present {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _self_signed(common_name: str) -> tuple[bytes, bytes]:
    """A PEM certificate and its unencrypted PEM key for ``common_name``, valid for two days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _delete_certificate(acm, arn: str) -> None:
    """Delete the imported certificate, waiting out the brief in-use window after its domain goes."""
    pause = 2.0
    for attempt in range(8):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)


def _delete_endpoint(ec2, vpce_id: str) -> None:
    """Delete the interface endpoint and wait until EC2 reports it deleted or unknown."""
    answer = ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
    failed = [u for u in answer.get("Unsuccessful", [])
              if u.get("Error", {}).get("Code") != "InvalidVpcEndpoint.NotFound"]
    if failed:
        raise AssertionError(f"endpoint delete was refused: {failed!r}")
    deadline = time.monotonic() + 300.0
    pause = 2.0
    while True:
        try:
            found = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                return
            raise
        if not found or found[0]["State"].lower() == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"endpoint still {found[0]['State']} 300s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _ec2_teardown(undo, not_found: str):
    """A cleanup running ``undo()``: gone on ``not_found``, and a dependency still draining
    (an endpoint's network interface) is waited out with a bounded backoff."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == not_found:
                    return
                if code != "DependencyViolation" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return run_undo


def _private_endpoint(ctx) -> str:
    """An execute-api interface endpoint in a VPC of the check's own; returns its id once available."""
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.execute-api"
    zones = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"][0]["AvailabilityZones"]
    open_zones = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = sorted(set(zones) & open_zones)
    assert usable, f"no available zone serves {service}; it lists {sorted(zones)!r}"

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-daa-")},
            {"Key": _TAG, "Value": CHECK},
        ]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/24", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.91.0.0/26", AvailabilityZone=usable[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-daa-sg-"),
        Description="sim2real access association endpoint group",
        VpcId=vpc_id, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))

    vpce_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service,
        SubnetIds=[subnet_id], SecurityGroupIds=[group_id], PrivateDnsEnabled=False,
        TagSpecifications=spec("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, vpce_id))
    assert re.fullmatch(r"vpce-[0-9a-f]+", vpce_id), f"the endpoint id {vpce_id!r} is not a vpce- id"

    deadline = time.monotonic() + 300.0
    pause = 2.0
    while True:
        state = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce_id])["VpcEndpoints"][0]["State"].lower()
        if state == "available":
            return vpce_id
        assert state in ("pending", "pendingacceptance"), f"the endpoint reached state {state!r}"
        assert time.monotonic() < deadline, f"the endpoint was still {state!r} after 300s"
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _associations_of(apigw, domain_arn: str) -> list[dict]:
    """Every access association this account owns on ``domain_arn``, across all pages."""
    found: list[dict] = []
    position = None
    while True:
        kwargs = {"resourceOwner": "SELF", "limit": 500}
        if position:
            kwargs["position"] = position
        page = apigw.get_domain_name_access_associations(**kwargs)
        found.extend(a for a in page.get("items", []) if a.get("domainNameArn") == domain_arn)
        position = page.get("position")
        if not position:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access association whose accessAssociationSourceType is not VPCE is refused with a
    ValidationException naming the allowed set and leaves the private domain unassociated, while
    the identical request with VPCE then associates the same endpoint.
    """
    apigw = ctx.client("apigateway")
    acm = ctx.client("acm")
    vpce_id = _private_endpoint(ctx)

    label = ctx.unique_name("sim2real-behav-daa-").lower()
    domain = f"{label}.example.com"
    cert_pem, key_pem = _self_signed(domain)
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": _TAG, "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, cert_arn))
    cert_form = rf"arn:aws:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]+"
    assert re.fullmatch(cert_form, cert_arn), f"the imported certificate ARN is {cert_arn!r}"

    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "execute-api:Invoke",
            "Resource": "execute-api:/*",
        }],
    })
    created = _throttle_bounded(lambda: apigw.create_domain_name(
        domainName=domain, certificateArn=cert_arn, securityPolicy="TLS_1_2",
        endpointConfiguration={"types": ["PRIVATE"]}, policy=policy, tags={_TAG: CHECK},
    ))
    ident = {"domainName": domain}
    if created.get("domainNameId"):
        ident["domainNameId"] = created["domainNameId"]

    def _drop_domain() -> None:
        try:
            apigw.delete_domain_name(**ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        _wait_gone(lambda: apigw.get_domain_name(**ident), "NotFoundException", "the private domain name")

    ctx.on_cleanup(_drop_domain)
    domain_arn = created["domainNameArn"]
    domain_id = re.escape(created["domainNameId"]) if created.get("domainNameId") else "[0-9a-z]+"
    domain_ref = rf"{re.escape(domain)}\+{domain_id}"
    domain_form = rf"arn:aws:apigateway:{re.escape(ctx.region)}:{ctx.account}:/domainnames/{domain_ref}"
    assert re.fullmatch(domain_form, domain_arn), f"the private domain name's ARN is {domain_arn!r}"
    read = apigw.get_domain_name(**ident)
    assert read["endpointConfiguration"]["types"] == ["PRIVATE"], read["endpointConfiguration"]

    def _undo(result) -> None:
        arn = result["domainNameAccessAssociationArn"]
        ctx.on_cleanup(lambda: apigw.delete_domain_name_access_association(
            domainNameAccessAssociationArn=arn))

    code, message = _refused(
        lambda: _throttle_bounded(lambda: apigw.create_domain_name_access_association(
            domainNameArn=domain_arn, accessAssociationSourceType="VPC",
            accessAssociationSource=vpce_id, tags={_TAG: CHECK},
        )),
        _undo,
    )
    assert code == "ValidationException", f"a source type of 'VPC' was refused with {code!r}: {message!r}"
    expected = (
        "1 validation error detected: Value 'VPC' at "
        "'createDomainNameAccessAssociationInput.accessAssociationSourceType' failed to satisfy "
        "constraint: Member must satisfy enum value set: [VPCE]"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    assert _associations_of(apigw, domain_arn) == [], "the refused request left an association"

    accepted = _throttle_bounded(lambda: apigw.create_domain_name_access_association(
        domainNameArn=domain_arn, accessAssociationSourceType="VPCE",
        accessAssociationSource=vpce_id, tags={_TAG: CHECK},
    ))
    assoc_arn = accepted.get("domainNameAccessAssociationArn")

    def _drop_association() -> None:
        try:
            apigw.delete_domain_name_access_association(domainNameAccessAssociationArn=assoc_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        deadline = time.monotonic() + 120.0
        while _associations_of(apigw, domain_arn):
            if time.monotonic() > deadline:
                raise AssertionError("the association still lists 120s after its delete")
            time.sleep(2)

    ctx.on_cleanup(_drop_association)
    assoc_form = (
        rf"arn:aws:apigateway:{re.escape(ctx.region)}:{ctx.account}:/domainnameaccessassociations/"
        rf"domainname/{re.escape(domain)}(\+{domain_id})?/vpcesource/{re.escape(vpce_id)}"
    )
    assert re.fullmatch(assoc_form, assoc_arn or ""), f"the accepted association's ARN is {assoc_arn!r}"
    assert accepted["accessAssociationSourceType"] == "VPCE", accepted
    assert accepted["accessAssociationSource"] == vpce_id, (
        f"the association names source {accepted['accessAssociationSource']!r}, not the endpoint it was given"
    )
    deadline = time.monotonic() + 60.0
    listed = _associations_of(apigw, domain_arn)
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _associations_of(apigw, domain_arn)
    assert [a["domainNameAccessAssociationArn"] for a in listed] == [assoc_arn], (
        f"the domain lists {len(listed)} associations, expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
