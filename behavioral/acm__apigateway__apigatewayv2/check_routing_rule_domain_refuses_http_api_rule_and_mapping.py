"""routing-rule-domain-refuses-http-api-rule-and-mapping."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "routing-rule-domain-refuses-http-api-rule-and-mapping"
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
        name=ctx.unique_name("sim2real-behav-rh-"), endpointConfiguration={"types": ["REGIONAL"]},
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


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; RAISES when fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call was accepted, expected a refusal")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A domain in ROUTING_RULE_THEN_BASE_PATH_MAPPING mode takes a routing rule and an API
    mapping to a REST API, but refuses both for an HTTP API, so neither appears on the domain.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-routing-mode.html
    """
    apigw, v2, acm = ctx.client("apigateway"), ctx.client("apigatewayv2"), ctx.client("acm")
    domain = ctx.unique_name("sim2real-rh-") + ".example.com"
    assert len(domain) <= 64, f"a certificate's first name is capped at 64 chars; {domain!r}"
    rest_id = _mock_api(ctx, apigw, "rest")
    http_id = v2.create_api(Name=ctx.unique_name("sim2real-behav-rh-"), ProtocolType="HTTP",
                            Tags=_TAG)["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=http_id), "NotFoundException"))
    v2.create_stage(ApiId=http_id, StageName="live")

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
    assert created["routingMode"] == "ROUTING_RULE_THEN_BASE_PATH_MAPPING", (
        f"CreateDomainName must echo the routing mode, got {created.get('routingMode')!r}")

    def rule_to(api_id, priority):
        return v2.create_routing_rule(
            DomainName=domain, Priority=priority,
            Conditions=[{"MatchHeaders": {"AnyOf": [{"Header": "x-version", "ValueGlob": "beta*"}]}}],
            Actions=[{"InvokeApi": {"ApiId": api_id, "Stage": "live"}}])

    # Legal neighbours: the same rule and mapping for a REST API are accepted.
    rest_rule = rule_to(rest_id, 10)
    ctx.on_cleanup(_teardown(lambda: v2.delete_routing_rule(
        DomainName=domain, RoutingRuleId=rest_rule["RoutingRuleId"]), "NotFoundException"))
    rest_map = v2.create_api_mapping(DomainName=domain, ApiId=rest_id, Stage="live",
                                     ApiMappingKey="r")
    ctx.on_cleanup(_teardown(lambda: v2.delete_api_mapping(
        DomainName=domain, ApiMappingId=rest_map["ApiMappingId"]), "NotFoundException"))

    got = _refusal(lambda: rule_to(http_id, 20))
    want = ("BadRequestException", "Invalid API protocol type. Only the REST protocol type is supported.")
    assert got == want, f"a routing rule to an HTTP API answered {got!r}, expected {want!r}"
    got = _refusal(lambda: v2.create_api_mapping(DomainName=domain, ApiId=http_id, Stage="live",
                                                 ApiMappingKey="h"))
    want = ("BadRequestException", "Currently, APIs with a protocol type of HTTP or WEBSOCKET "
            "cannot be associated to domains that have a routingMode that uses RoutingRules.")
    assert got == want, f"an API mapping to an HTTP API answered {got!r}, expected {want!r}"

    rules = [(r["Priority"], r["Actions"][0]["InvokeApi"]["ApiId"])
             for r in v2.list_routing_rules(DomainName=domain)["RoutingRules"]]
    assert rules == [(10, rest_id)], f"the domain must hold only the REST rule, got {len(rules)} rule(s)"
    mapped = [(m["ApiMappingKey"], m["ApiId"]) for m in v2.get_api_mappings(DomainName=domain)["Items"]]
    assert mapped == [("r", rest_id)], (
        f"the domain must hold only the REST mapping, got keys {[k for k, _ in mapped]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
