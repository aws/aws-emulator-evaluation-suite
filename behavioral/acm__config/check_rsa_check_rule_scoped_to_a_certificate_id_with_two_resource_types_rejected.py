"""rsa-check-rule-scoped-to-a-certificate-id-with-two-resource-types-rejected."""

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

CHECK = "rsa-check-rule-scoped-to-a-certificate-id-with-two-resource-types-rejected"
GROUP = "e2e"
SERVICES = ["acm", "config"]

_CERT_TYPE = "AWS::ACM::Certificate"
_RULE_GONE_WAIT_S = 300.0


def _refusal(fn):
    """(code, message) of the refusal fn() raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _paced(fn):
    """fn() with a bounded back-off on Config's throttle code."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _rules_named(cfg, name):
    try:
        return _paced(lambda: cfg.describe_config_rules(ConfigRuleNames=[name]))["ConfigRules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
            return []
        raise


def _remove_rule(ctx, cfg, name):
    """Delete the rule, wait out an evaluation that holds it, and poll until it no longer lists."""
    for attempt in range(10):
        try:
            _paced(lambda: cfg.delete_config_rule(ConfigRuleName=name))
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(3.0 * (attempt + 1))
    left = ctx.time_left()
    end = time.monotonic() + (_RULE_GONE_WAIT_S if left is None else max(5.0, min(_RULE_GONE_WAIT_S, left - 10.0)))
    pause = 2.0
    while _rules_named(cfg, name):
        if time.monotonic() >= end:
            raise AssertionError(f"rule {name!r} still listed after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _hold_recorder_slot(ctx, cfg):
    """Config keeps one recorder per Region: note any that exists, remove it before this check
    creates its own, and recreate exactly what was noted after the rest is torn down."""
    prior = [
        r
        for r in _paced(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    live = {
        s["name"]
        for s in _paced(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
        if s.get("recording")
    }
    channels = _paced(cfg.describe_delivery_channels)["DeliveryChannels"]

    def restore():
        for r in prior:
            body = {k: r[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in r}
            _paced(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))
        for c in channels:
            _paced(lambda c=c: cfg.put_delivery_channel(DeliveryChannel=c))
        for r in prior:
            if r["name"] in live:
                _paced(lambda n=r["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n))

    ctx.on_cleanup(restore)
    for r in prior:
        _paced(lambda n=r["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for c in channels:
        _paced(lambda n=c["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for r in prior:
        _paced(lambda n=r["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _idle_recorder(ctx, cfg, iam):
    """A stopped recorder for ACM certificates, which Config requires before it accepts a rule."""
    role = ctx.unique_name("sim2real-xsvc-cfgacm-scope-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "config.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "acm-config-scope"}],
    )["Role"]["Arn"]

    def drop_role():
        for undo in (
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="read"),
            lambda: iam.delete_role(RoleName=role),
        ):
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(drop_role)
    iam.put_role_policy(
        RoleName=role,
        PolicyName="read",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["acm:DescribeCertificate", "acm:ListCertificates"],
                        "Resource": "*",
                    }
                ],
            }
        ),
    )
    name = ctx.unique_name("sim2real-xsvc-cfgacm-scoperec-")[:256]
    body = {
        "name": name,
        "roleARN": role_arn,
        "recordingGroup": {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "resourceTypes": [_CERT_TYPE],
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
        },
    }
    # A fresh role is not assumable at once, and IAM exposes no signal for when it becomes so.
    for attempt in range(10):
        try:
            _paced(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))

    def drop_recorder():
        try:
            _paced(lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=name))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchConfigurationRecorderException":
                raise

    ctx.on_cleanup(drop_recorder)


def _certificate(ctx, acm):
    """Import a self-signed 2048-bit certificate and return its ARN."""
    host = "scoped.example.com"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    arn = acm.import_certificate(
        Certificate=cert.public_bytes(serialization.Encoding.PEM),
        PrivateKey=key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        Tags=[{"Key": "sim2real", "Value": "acm-config-scope"}],
    )["CertificateArn"]
    cert_arn = (
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:\d{{12}}:certificate/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert isinstance(arn, str) and re.fullmatch(cert_arn, arn), (
        f"ImportCertificate must return an ACM certificate ARN, got {arn!r}"
    )

    def drop():
        try:
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop)
    return arn


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """A Config rule scoped to one ACM certificate by id must name exactly one resource type: a
    second type is refused and creates no rule, while the one-type scope is accepted as sent.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_Scope.html
    """
    cfg = ctx.client("config")
    acm = ctx.client("acm")
    _hold_recorder_slot(ctx, cfg)
    _idle_recorder(ctx, cfg, ctx.client("iam"))
    cert_arn = _certificate(ctx, acm)
    assert acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]["Type"] == "IMPORTED", (
        "the scoped certificate must be an imported ACM certificate"
    )

    refused = ctx.unique_name("sim2real-xsvc-cfgacm-two-")[:128]
    ctx.on_cleanup(lambda: _remove_rule(ctx, cfg, refused))
    got = _refusal(
        lambda: _paced(
            lambda: cfg.put_config_rule(
                ConfigRule={
                    "ConfigRuleName": refused,
                    "Source": {"Owner": "AWS", "SourceIdentifier": "ACM_CERTIFICATE_RSA_CHECK"},
                    "Scope": {
                        "ComplianceResourceTypes": [_CERT_TYPE, "AWS::ApiGateway::RestApi"],
                        "ComplianceResourceId": cert_arn,
                    },
                }
            )
        )
    )
    assert got == ("InvalidParameterValueException", "A single resourceType should be provided when resourceId is provided in scope"), (
        f"a resource-id scope with two types must be refused, got {got!r}"
    )
    assert _rules_named(cfg, refused) == [], "the refused rule must not exist"

    accepted = ctx.unique_name("sim2real-xsvc-cfgacm-one-")[:128]
    _paced(
        lambda: cfg.put_config_rule(
            ConfigRule={
                "ConfigRuleName": accepted,
                "Source": {"Owner": "AWS", "SourceIdentifier": "ACM_CERTIFICATE_RSA_CHECK"},
                "Scope": {"ComplianceResourceTypes": [_CERT_TYPE], "ComplianceResourceId": cert_arn},
            },
            Tags=[{"Key": "sim2real", "Value": "acm-config-scope"}],
        )
    )
    ctx.on_cleanup(lambda: _remove_rule(ctx, cfg, accepted))
    rules = _rules_named(cfg, accepted)
    assert len(rules) == 1, f"the one-type scope must create one rule, listed {len(rules)}"
    scope = rules[0]["Scope"]
    assert scope.get("ComplianceResourceTypes") == [_CERT_TYPE], (
        f"the stored scope types are {scope.get('ComplianceResourceTypes')!r}"
    )
    assert scope.get("ComplianceResourceId") == cert_arn, (
        "the stored scope id must be the certificate's ARN, got one of length "
        f"{len(scope.get('ComplianceResourceId') or '')}"
    )
    assert rules[0]["Source"]["SourceIdentifier"] == "ACM_CERTIFICATE_RSA_CHECK", rules[0]["Source"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
