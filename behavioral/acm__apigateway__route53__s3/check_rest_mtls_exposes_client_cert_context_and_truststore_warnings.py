"""rest-mtls-exposes-client-cert-context-and-truststore-warnings."""
from __future__ import annotations

import datetime
import json
import os
import shutil
import socket
import ssl
import tempfile
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "rest-mtls-exposes-client-cert-context-and-truststore-warnings"
GROUP = "custom-domain"
SERVICES = ["acm", "apigateway", "route53", "s3"]

_TAGS = {"sim2real": CHECK}
_TAG_LIST = [{"Key": "sim2real", "Value": CHECK}]
_NO_CERT_ALERTS = ("TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_HANDSHAKE_FAILURE")
_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_ANSWER = ('{"subjectDN": "$context.identity.clientCert.subjectDN", '
           '"issuerDN": "$context.identity.clientCert.issuerDN", '
           '"serialNumber": "$context.identity.clientCert.serialNumber"}')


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


def _settled(fn, *, budget_s=600.0):
    """fn() retried while the domain still applies an earlier update, bounded."""
    deadline = time.monotonic() + budget_s
    backoff = 1.0
    while True:
        try:
            return _patient(fn)
        except ClientError as exc:
            busy = "update in progress" in exc.response["Error"].get("Message", "")
            if not busy or time.monotonic() >= deadline:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 10)


def _available(apigw, domain, *, budget_s=600.0):
    """GetDomainName once the domain is AVAILABLE; fails past the bound."""
    deadline = time.monotonic() + budget_s
    backoff = 1.0
    while True:
        described = _patient(lambda: apigw.get_domain_name(domainName=domain))
        if described.get("domainNameStatus") == "AVAILABLE":
            return described
        assert time.monotonic() < deadline, f"the domain never became AVAILABLE: {described!r}"
        time.sleep(backoff)
        backoff = min(backoff * 2, 5)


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


def _release_certificate(acm, arn):
    """Delete the certificate once the deleted domain no longer holds it; raises past the bound."""
    deadline = time.monotonic() + 420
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


def _authority(common_name, *, days_valid=365, already_expired=False):
    """A self-signed CA certificate and key; ``already_expired`` makes one whose validity ended."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    start, end = (now - datetime.timedelta(days=10), now - datetime.timedelta(days=5)) if (
        already_expired) else (now - datetime.timedelta(days=1), now + datetime.timedelta(days=days_valid))
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _client_cert(common_name, organization, issuer, issuer_key):
    """A client-auth leaf for ``common_name``/``organization`` signed by the issuer."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
                                 x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(issuer.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )
    return cert, key


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _get(ctx, gateway_host, server_name, cert_files=None):
    """(status, body) of GET /who on the published gateway host with ``server_name`` as SNI and
    Host, presenting the client certificate in ``cert_files`` when given. Raises on a transport
    or handshake failure; an answerless close is (None, "")."""
    url = urlsplit(ctx.endpoint_url(gateway_host))
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    if cert_files:
        tls.load_cert_chain(*cert_files)
    with socket.create_connection((url.hostname, url.port or 443), timeout=15) as raw:
        with tls.wrap_socket(raw, server_hostname=server_name) as conn:
            conn.sendall(f"GET /who HTTP/1.1\r\nHost: {server_name}\r\n"
                         "Connection: close\r\n\r\n".encode())
            data = b""
            while chunk := conn.recv(8192):
                data += chunk
    if not data:
        return None, ""
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), body.decode(errors="replace")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data", "requires:dns-baseline")
def run(ctx) -> None:
    """A REST mTLS domain names an expired truststore CA in truststoreWarnings until the truststore
    is replaced, refuses a client presenting no certificate at the TLS layer, and gives a trusted
    one's subject, issuer and serial to the integration as $context.identity.clientCert.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-mutual-tls.html
    """
    acm, apigw = ctx.client("acm"), ctx.client("apigateway")
    route53, s3 = ctx.client("route53"), ctx.client("s3")
    apex, zone_id = _dns_baseline(route53)
    label = ctx.unique_name("r")
    domain = f"{label}.{apex}"
    assert len(domain) <= 64, f"a certificate's first name is capped at 64 chars; {domain!r}"

    bucket = ctx.unique_name("sim2real-behav-mtls-")
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG_LIST})
    trusted, trusted_key = _authority(f"trusted-{label}")
    stale, _ = _authority(f"stale-{label}", already_expired=True)
    for key, body in (("good.pem", _pem(trusted)), ("mixed.pem", _pem(trusted) + _pem(stale))):
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        ctx.on_cleanup(_teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k),
                                 "NoSuchKey", "NoSuchBucket"))

    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-behav-mtls-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   disableExecuteApiEndpoint=True, tags=_TAGS)["id"]
    ctx.on_cleanup(_teardown(lambda: _patient(lambda: apigw.delete_rest_api(restApiId=api_id)),
                             "NotFoundException"))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="who")["id"]
    at = {"restApiId": api_id, "resourceId": leaf, "httpMethod": "GET"}
    apigw.put_method(authorizationType="NONE", **at)
    apigw.put_integration(type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'},
                          **at)
    apigw.put_method_response(statusCode="200", **at)
    apigw.put_integration_response(statusCode="200",
                                   responseTemplates={"application/json": _ANSWER}, **at)
    _patient(lambda: apigw.create_deployment(restApiId=api_id, stageName="live"))

    cert_arn = _public_certificate(ctx, acm, route53, zone_id, domain)
    mixed_uri, good_uri = f"s3://{bucket}/mixed.pem", f"s3://{bucket}/good.pem"
    _patient(lambda: apigw.create_domain_name(
        domainName=domain, regionalCertificateArn=cert_arn, securityPolicy="TLS_1_2",
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAGS,
        mutualTlsAuthentication={"truststoreUri": mixed_uri}))
    ctx.on_cleanup(_teardown(lambda: _settled(lambda: apigw.delete_domain_name(domainName=domain)),
                             "NotFoundException"))
    warned = _available(apigw, domain)["mutualTlsAuthentication"]
    assert warned == {
        "truststoreUri": mixed_uri,
        "truststoreWarnings": [f"CN=stale-{label}->Certificate has expired"],
    }, f"an expired CA in the truststore must be named in truststoreWarnings, got {warned!r}"

    _settled(lambda: apigw.update_domain_name(domainName=domain, patchOperations=[
        {"op": "replace", "path": "/mutualTlsAuthentication/truststoreUri", "value": good_uri}]))
    apigw.create_base_path_mapping(domainName=domain, restApiId=api_id, stage="live")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_base_path_mapping(domainName=domain, basePath="(none)"),
        "NotFoundException"))
    described = _available(apigw, domain)
    assert described["mutualTlsAuthentication"] == {"truststoreUri": good_uri}, (
        f"a truststore of valid CAs carries no warnings, got {described['mutualTlsAuthentication']!r}"
    )
    gateway_host = described["regionalDomainName"]

    tmp = tempfile.mkdtemp(prefix="sim2real-mtls-")
    ctx.on_cleanup(lambda: shutil.rmtree(tmp))
    cert, key = _client_cert(f"ok-{label}", "Example Corp", trusted, trusted_key)
    paths = (os.path.join(tmp, "ok.pem"), os.path.join(tmp, "ok.key"))
    with open(paths[0], "wb") as f:
        f.write(_pem(cert))
    with open(paths[1], "wb") as f:
        # A key generated moments ago in this process for this request; not a credential.
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))

    deadline = time.monotonic() + 600
    served = None
    backoff = 1.0
    while time.monotonic() < deadline:
        try:
            served = _get(ctx, gateway_host, domain, paths)
        except (OSError, ssl.SSLError) as exc:
            served = f"{type(exc).__name__}: {exc}"
        if isinstance(served, tuple) and served[0] == 200:
            break
        time.sleep(backoff)
        backoff = min(backoff * 2, 5)
    assert isinstance(served, tuple) and served[0] == 200, (
        f"a client certificate the truststore trusts must be served, got {served!r}")
    assert json.loads(served[1]) == {
        "subjectDN": f"O=Example Corp,CN=ok-{label}",
        "issuerDN": f"CN=trusted-{label}",
        "serialNumber": str(cert.serial_number),
    }, f"$context.identity.clientCert must describe the presented certificate, got {served[1]!r}"

    # No certificate: the gateway ends the connection without any HTTP answer.
    try:
        refused = _get(ctx, gateway_host, domain)
    except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
        refused = (None, "")
    except ssl.SSLError as exc:
        # TLS 1.3 may instead end the handshake with a certificate-required alert.
        refused = (None, "") if exc.reason in _NO_CERT_ALERTS else f"{type(exc).__name__}: {exc}"
    assert refused == (None, ""), (
        f"a request presenting no client certificate must get no HTTP answer, got {refused!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
