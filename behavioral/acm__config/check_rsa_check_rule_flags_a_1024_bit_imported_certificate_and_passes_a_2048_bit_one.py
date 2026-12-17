"""rsa-check-rule-flags-a-1024-bit-imported-certificate-and-passes-a-2048-bit-one."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "rsa-check-rule-flags-a-1024-bit-imported-certificate-and-passes-a-2048-bit-one"
GROUP = "e2e"
SERVICES = ["acm", "config"]

_CERT_TYPE = "AWS::ACM::Certificate"
_RECORDED_WAIT_S = 600.0
_VERDICT_WAIT_S = 480.0
_RULE_GONE_WAIT_S = 300.0


def _throttle_safe(fn):
    """Run fn, backing off on Config's throttle code a bounded number of times."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""
    try:
        _throttle_safe(fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    span = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    return time.monotonic() + span


def _wait_for(ctx, read, done, cap_s, what):
    """Read until done(value) holds; backs off from 2 s and raises with the last value."""
    end = _deadline(ctx, cap_s)
    pause = 2.0
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what}: not reached; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _keep_prior_recording_state(ctx, cfg):
    """One recorder and one delivery channel per Region: note what exists, clear it so this
    check can make its own, and put the noted state back after everything else is torn down."""
    recorders = [
        r
        for r in _throttle_safe(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    running = {
        s["name"]
        for s in _throttle_safe(cfg.describe_configuration_recorder_status)[
            "ConfigurationRecordersStatus"
        ]
        if s.get("recording")
    }
    channels = _throttle_safe(cfg.describe_delivery_channels)["DeliveryChannels"]

    def put_back():
        for r in recorders:
            body = {k: r[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in r}
            _throttle_safe(lambda b=body: cfg.put_configuration_recorder(ConfigurationRecorder=b))
        for c in channels:
            _throttle_safe(lambda c=c: cfg.put_delivery_channel(DeliveryChannel=c))
        for r in recorders:
            if r["name"] in running:
                _throttle_safe(
                    lambda n=r["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n)
                )

    ctx.on_cleanup(put_back)
    for r in recorders:
        _throttle_safe(lambda n=r["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for c in channels:
        _throttle_safe(lambda n=c["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for r in recorders:
        _throttle_safe(
            lambda n=r["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n)
        )


def _recorder_role(ctx, iam, bucket):
    """A role Config assumes to read certificates, report rule verdicts and write to the bucket."""
    name = ctx.unique_name("sim2real-xsvc-cfgacm-role-")[:64]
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
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK[:200]}],
    )["Role"]["Arn"]

    def drop_role():
        _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="record"), "NoSuchEntity")
        _gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")

    ctx.on_cleanup(drop_role)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["acm:DescribeCertificate", "acm:ListCertificates", "acm:ListTagsForCertificate", "acm:GetCertificate"],
                "Resource": "*",
            },
            {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="record", PolicyDocument=json.dumps(policy))
    return arn


def _delivery_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-xsvc-cfgacm-").lower()[:63]
    kwargs = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def drop_bucket():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
        _gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")

    ctx.on_cleanup(drop_bucket)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "acm-config"}]})
    return bucket


def _start_recording_certificates(ctx, cfg, role_arn, bucket):
    """A recorder limited to ACM certificates, its delivery channel, and recording started."""
    recorder = ctx.unique_name("sim2real-xsvc-cfgacm-rec-")[:256]
    body = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "resourceTypes": [_CERT_TYPE],
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
        },
    }
    # A new role is not assumable at once and IAM reports no moment it becomes so.
    for attempt in range(10):
        try:
            _throttle_safe(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=body))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )
    channel = ctx.unique_name("sim2real-xsvc-cfgacm-ch-")[:256]
    for attempt in range(10):
        try:
            _throttle_safe(
                lambda: cfg.put_delivery_channel(
                    DeliveryChannel={"name": channel, "s3BucketName": bucket}
                )
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientDeliveryPolicyException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
            "NoSuchDeliveryChannelException",
        )
    )
    _throttle_safe(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=recorder))
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )


def _self_signed(bits, host):
    """A self-signed RSA certificate of the given modulus size, as PEM certificate and key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_key = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), pem_key


def _import(ctx, acm, bits):
    cert, key = _self_signed(bits, f"rsa{bits}.example.com")
    arn = acm.import_certificate(
        Certificate=cert,
        PrivateKey=key,
        Tags=[{"Key": "sim2real", "Value": "acm-config"}],
    )["CertificateArn"]
    ctx.on_cleanup(
        lambda a=arn: _gone_ok(lambda: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException")
    )
    return arn


def _history(cfg, arn):
    try:
        return cfg.get_resource_config_history(resourceType=_CERT_TYPE, resourceId=arn, limit=5)[
            "configurationItems"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotDiscoveredException":
            return []
        raise


def _verdicts(cfg, rule):
    out = {}
    kwargs = {"ConfigRuleName": rule, "ComplianceTypes": ["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE"]}
    while True:
        page = _throttle_safe(lambda: cfg.get_compliance_details_by_config_rule(**kwargs))
        for r in page["EvaluationResults"]:
            q = r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            out[q["ResourceId"]] = (q["ResourceType"], r["ComplianceType"])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _drop_rule(ctx, cfg, rule):
    for attempt in range(10):
        try:
            _throttle_safe(lambda: cfg.delete_config_rule(ConfigRuleName=rule))
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            # An evaluation still in flight holds the rule.
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(3.0 * (attempt + 1))

    def listed():
        try:
            return _throttle_safe(lambda: cfg.describe_config_rules(ConfigRuleNames=[rule]))["ConfigRules"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
                return []
            raise

    _wait_for(ctx, listed, lambda rules: rules == [], _RULE_GONE_WAIT_S, f"rule {rule!r} deleted")


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:e2e",
    "dp:api",
    "plane:data",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """ACM_CERTIFICATE_RSA_CHECK reports an imported 1024-bit RSA certificate NON_COMPLIANT and a
    2048-bit twin COMPLIANT, by the key length ACM reads from each certificate.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/acm-certificate-rsa-check.html
    """
    cfg = ctx.client("config")
    acm = ctx.client("acm")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    _keep_prior_recording_state(ctx, cfg)
    bucket = _delivery_bucket(ctx, s3)
    role_arn = _recorder_role(ctx, iam, bucket)
    _start_recording_certificates(ctx, cfg, role_arn, bucket)

    short_arn = _import(ctx, acm, 1024)
    long_arn = _import(ctx, acm, 2048)
    algorithms = {
        arn: acm.describe_certificate(CertificateArn=arn)["Certificate"]["KeyAlgorithm"]
        for arn in (short_arn, long_arn)
    }
    assert algorithms == {short_arn: "RSA-1024", long_arn: "RSA-2048"}, (
        f"ACM reports key algorithms {sorted(algorithms.values())!r}, expected RSA-1024 and RSA-2048"
    )

    for arn in (short_arn, long_arn):
        items = _wait_for(
            ctx, lambda a=arn: _history(cfg, a), bool, _RECORDED_WAIT_S,
            "a configuration item for an imported certificate",
        )
        assert items[0]["resourceType"] == _CERT_TYPE and items[0]["resourceId"] == arn, (
            f"the recorded item names {items[0]['resourceType']!r} and an id equal to the "
            f"certificate's: {items[0]['resourceId'] == arn!r}"
        )

    rule = ctx.unique_name("sim2real-xsvc-cfgacm-rule-")[:128]
    _throttle_safe(
        lambda: cfg.put_config_rule(
            ConfigRule={
                "ConfigRuleName": rule,
                "Source": {"Owner": "AWS", "SourceIdentifier": "ACM_CERTIFICATE_RSA_CHECK"},
                "Scope": {"ComplianceResourceTypes": [_CERT_TYPE]},
            },
            Tags=[{"Key": "sim2real", "Value": "acm-config"}],
        )
    )
    ctx.on_cleanup(lambda: _drop_rule(ctx, cfg, rule))

    try:
        verdicts = _wait_for(
            ctx,
            lambda: _verdicts(cfg, rule),
            lambda v: short_arn in v and long_arn in v,
            _VERDICT_WAIT_S,
            "verdicts for both imported certificates",
        )
    except AssertionError as exc:
        status = _throttle_safe(
            lambda: cfg.describe_config_rule_evaluation_status(ConfigRuleNames=[rule])
        )["ConfigRulesEvaluationStatus"]
        raise AssertionError(f"{exc}; rule evaluation status {status!r}") from None
    assert verdicts[short_arn] == (_CERT_TYPE, "NON_COMPLIANT"), (
        f"the 1024-bit certificate must be NON_COMPLIANT, got {verdicts[short_arn]!r}"
    )
    assert verdicts[long_arn] == (_CERT_TYPE, "COMPLIANT"), (
        f"the 2048-bit certificate must be COMPLIANT, got {verdicts[long_arn]!r}"
    )

    per_resource = {}
    for arn in (short_arn, long_arn):
        page = _throttle_safe(
            lambda a=arn: cfg.get_compliance_details_by_resource(
                ResourceType=_CERT_TYPE, ResourceId=a, ComplianceTypes=["COMPLIANT", "NON_COMPLIANT"]
            )
        )
        per_resource[arn] = sorted(
            r["ComplianceType"]
            for r in page["EvaluationResults"]
            if r["EvaluationResultIdentifier"]["EvaluationResultQualifier"]["ConfigRuleName"] == rule
        )
    assert per_resource == {short_arn: ["NON_COMPLIANT"], long_arn: ["COMPLIANT"]}, (
        f"the per-resource view disagrees with the per-rule view: {sorted(per_resource.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
