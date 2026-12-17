"""tenant-certificate-pending-validation-rejected."""

from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "tenant-certificate-pending-validation-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["acm", "cloudfront"]

#: CloudFront is a global service whose control plane answers in us-east-1.
CF_REGION = "us-east-1"
#: The AWS managed CachingOptimized cache policy.
MANAGED_CACHE_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"
EXPECTED = (
    400,
    "InvalidArgument",
    "The specified SSL certificate doesn't exist, isn't in us-east-1 region, isn't valid, or "
    "doesn't include a valid certificate chain.",
)
UNVALIDATED_DOMAIN = (
    400,
    "InvalidArgument",
    "The specified domain isn't valid. Specify a domain that was previously validated and try again.",
)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tenant naming a us-east-1 ACM certificate still pending validation is refused by the
    certificate check and not created; an issued us-east-1 certificate for the same domain passes
    it and meets the domain-ownership refusal instead, and a CloudFront-managed certificate request is created.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html
    """
    cf = ctx.client("cloudfront", region=CF_REGION)
    # CloudFront takes tenant certificates only from ACM in us-east-1.
    acm = ctx.client("acm", region=CF_REGION)
    token = ctx.unique_name("sim2real-tpv-").lower()
    domain = f"shop.{token}.example.com"

    cert_arn = _request_certificate(ctx, acm, domain)
    cert = _poll(lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
                 lambda c: c.get("Status") != "PENDING_VALIDATION" or c.get("DomainName") == domain,
                 _wait_s(ctx), "the requested certificate reading back")
    assert (cert.get("Status"), cert.get("Type")) == ("PENDING_VALIDATION", "AMAZON_ISSUED"), (
        f"the requested certificate reads Status/Type {(cert.get('Status'), cert.get('Type'))!r}"
    )

    issued_arn = _import_certificate(ctx, acm, domain)

    dist_id = _new_tenant_only_distribution(ctx, cf, token)
    name = f"{token}-shop"
    got = _refusal(ctx, cf, dist_id, name, domain, cert_arn)
    assert got == EXPECTED, f"CreateDistributionTenant with that certificate answered {got!r}"
    assert name not in _tenant_names(cf, dist_id), "the refused request left a tenant behind"

    # An issued certificate for the same domain passes the certificate check and is refused
    # only at the later domain-ownership check.
    issued = _refusal(ctx, cf, dist_id, name, domain, issued_arn)
    assert issued == UNVALIDATED_DOMAIN, f"the same tenant with an issued certificate answered {issued!r}"
    assert name not in _tenant_names(cf, dist_id), "the refused request left a tenant behind"

    tenant_id = _new_tenant(ctx, cf, dist_id, name, domain)
    assert name in _tenant_names(cf, dist_id), "the control tenant is not listed on its distribution"
    tenant = cf.get_distribution_tenant(Identifier=tenant_id)["DistributionTenant"]
    assert [d.get("Domain") for d in tenant.get("Domains") or []] == [domain], (
        f"the control tenant reads domains {tenant.get('Domains')!r}"
    )


def _refusal(ctx, cf, dist_id: str, name: str, domain: str, cert_arn: str) -> tuple:
    """(HTTP status, code, message) of a refused tenant naming ``cert_arn``; an accepted one raises."""
    try:
        made = cf.create_distribution_tenant(
            DistributionId=dist_id, Name=name, Domains=[{"Domain": domain}],
            Customizations={"Certificate": {"Arn": cert_arn}},
            Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
        )["DistributionTenant"]
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    ctx.on_cleanup(lambda: _retire_tenant(ctx, cf, made["Id"]))
    raise AssertionError(f"a tenant naming {cert_arn.split(':')[3]} certificate was created")


def _self_signed(domain: str) -> tuple:
    """PEM certificate and key of a self-signed certificate for ``domain``."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_key = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), pem_key


def _import_certificate(ctx, acm, domain: str) -> str:
    """Import a self-signed certificate for ``domain`` and read it ISSUED; its delete is registered."""
    pem_cert, pem_key = _self_signed(domain)
    arn = acm.import_certificate(
        Certificate=pem_cert, PrivateKey=pem_key, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]

    def drop() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    shape = rf"arn:aws[a-z-]*:acm:{CF_REGION}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"ImportCertificate returned an ARN of {len(arn)} chars"
    cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
    assert (cert.get("Status"), cert.get("Type")) == ("ISSUED", "IMPORTED"), (
        f"the imported certificate reads Status/Type {(cert.get('Status'), cert.get('Type'))!r}"
    )
    return arn


def _request_certificate(ctx, acm, domain: str) -> str:
    """Request a DNS-validated certificate for ``domain``, which stays pending; delete registered."""
    arn = acm.request_certificate(
        DomainName=domain, ValidationMethod="DNS",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]

    def drop() -> None:
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    shape = rf"arn:aws[a-z-]*:acm:{CF_REGION}:{ctx.account}:certificate/[0-9a-f-]{{36}}"
    assert re.fullmatch(shape, arn), f"RequestCertificate returned an ARN of {len(arn)} chars"
    return arn


def _tenant_names(cf, dist_id: str) -> set:
    names, marker = set(), None
    while True:
        kwargs = {"AssociationFilter": {"DistributionId": dist_id}}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_distribution_tenants(**kwargs)
        names.update(t.get("Name") for t in page.get("DistributionTenantList") or [])
        marker = page.get("NextMarker")
        if not marker:
            return names


def _wait_s(ctx, floor: float = 60.0) -> float:
    left = ctx.time_left()
    return max(floor, (left if left is not None else 900.0) - 30.0)


def _poll(read, done, budget_s: float, what: str):
    """Read until done(value) holds; raise naming the last value when budget_s runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _new_tenant_only_distribution(ctx, cf, token: str) -> str:
    config = {
        "CallerReference": token,
        "Comment": token,
        "Enabled": True,
        "ConnectionMode": "tenant-only",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443,
                                   "OriginProtocolPolicy": "https-only"},
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": MANAGED_CACHE_POLICY,
        },
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
    }
    dist_id = cf.create_distribution(DistributionConfig=config)["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _retire_distribution(ctx, cf, dist_id))
    assert re.fullmatch(r"E[0-9A-Z]{10,15}", dist_id), f"distribution id of {len(dist_id)} chars"
    return dist_id


def _retire_distribution(ctx, cf, dist_id: str) -> None:
    """Disable, wait for Deployed, delete."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
        config, etag = got["DistributionConfig"], got["ETag"]
        if config["Enabled"]:
            config["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)
        etag = _poll(lambda: cf.get_distribution(Id=dist_id),
                     lambda r: r["Distribution"]["Status"] == "Deployed",
                     _wait_s(ctx), f"distribution {dist_id} deploying")["ETag"]
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


def _new_tenant(ctx, cf, dist_id: str, name: str, domain: str) -> str:
    tenant_id = cf.create_distribution_tenant(
        DistributionId=dist_id, Name=name, Domains=[{"Domain": domain}],
        ManagedCertificateRequest={"ValidationTokenHost": "self-hosted"},
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )["DistributionTenant"]["Id"]
    ctx.on_cleanup(lambda: _retire_tenant(ctx, cf, tenant_id))
    assert re.fullmatch(r"dt_[A-Za-z0-9]+", tenant_id), (
        f"CreateDistributionTenant returned an id of {len(tenant_id)} chars, prefix {tenant_id[:3]!r}"
    )
    return tenant_id


def _retire_tenant(ctx, cf, tenant_id: str) -> None:
    """Disable the tenant, delete it, and read it gone."""
    try:
        got = cf.get_distribution_tenant(Identifier=tenant_id)
        etag = got["ETag"]
        if got["DistributionTenant"].get("Enabled"):
            etag = cf.update_distribution_tenant(Id=tenant_id, IfMatch=etag, Enabled=False)["ETag"]
        cf.delete_distribution_tenant(Id=tenant_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise

    def gone() -> bool:
        try:
            cf.get_distribution_tenant(Identifier=tenant_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFound":
                return True
            raise
        return False

    _poll(gone, bool, _wait_s(ctx), f"tenant {tenant_id} deleting")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
