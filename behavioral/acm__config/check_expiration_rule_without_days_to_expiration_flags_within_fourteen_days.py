"""expiration-rule-without-days-to-expiration-flags-within-fourteen-days."""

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

CHECK = "expiration-rule-without-days-to-expiration-flags-within-fourteen-days"
GROUP = "e2e"
SERVICES = ["acm", "config"]

_CERT = "AWS::ACM::Certificate"
_RULE_ID = "ACM_CERTIFICATE_EXPIRATION_CHECK"
#: Recording a new certificate and evaluating a new rule each take minutes; bounds stop a hung poll.
_DISCOVERY_BUDGET_S = 600.0
_VERDICT_BUDGET_S = 600.0
_RULE_GONE_BUDGET_S = 180.0
_ALL_VERDICTS = ["COMPLIANT", "NON_COMPLIANT", "NOT_APPLICABLE"]


def _calm(call):
    """call(), waiting out Config's throttle code a bounded number of times."""
    pause = 2.0
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottlingException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup running undo(); only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            _calm(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _poll(ctx, read, ok, budget_s, what):
    """read() until ok(value); reads first, backs off from 2 s, raises quoting the last value."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 30.0))
    end = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _hold_prior_recording(ctx, cfg):
    """Config allows one customer recorder and one delivery channel per Region: note any present,
    remove them so this run can record, and register putting them back after everything else."""
    recorders = [
        r
        for r in _calm(cfg.describe_configuration_recorders)["ConfigurationRecorders"]
        if not r.get("servicePrincipal")
    ]
    statuses = _calm(cfg.describe_configuration_recorder_status)["ConfigurationRecordersStatus"]
    was_recording = {s["name"] for s in statuses if s.get("recording")}
    channels = _calm(cfg.describe_delivery_channels)["DeliveryChannels"]

    def restore():
        for r in recorders:
            spec = {k: r[k] for k in ("name", "roleARN", "recordingGroup", "recordingMode") if k in r}
            _calm(lambda s=spec: cfg.put_configuration_recorder(ConfigurationRecorder=s))
        for c in channels:
            _calm(lambda c=c: cfg.put_delivery_channel(DeliveryChannel=c))
        for r in recorders:
            if r["name"] in was_recording:
                _calm(lambda n=r["name"]: cfg.start_configuration_recorder(ConfigurationRecorderName=n))

    ctx.on_cleanup(restore)
    for r in recorders:
        _calm(lambda n=r["name"]: cfg.stop_configuration_recorder(ConfigurationRecorderName=n))
    for c in channels:
        _calm(lambda n=c["name"]: cfg.delete_delivery_channel(DeliveryChannelName=n))
    for r in recorders:
        _calm(lambda n=r["name"]: cfg.delete_configuration_recorder(ConfigurationRecorderName=n))


def _empty_and_drop_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _start_recording_certificates(ctx, cfg, iam, s3):
    """An S3 history bucket, a role Config assumes, a certificate-only recorder, its channel."""
    bucket = ctx.unique_name("sim2real-xsvc-acmexp-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "acm-config"}]})

    role = ctx.unique_name("sim2real-xsvc-acmexp-")[:64]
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
        Tags=[{"Key": "sim2real", "Value": "acm-config"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "acm:DescribeCertificate",
                    "acm:ListCertificates",
                    "acm:ListTagsForCertificate",
                ],
                "Resource": "*",
            },
            # A managed rule reports its verdicts through the recorder's role.
            {"Effect": "Allow", "Action": "config:PutEvaluations", "Resource": "*"},
            {"Effect": "Allow", "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="recording", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="recording"), "NoSuchEntity")
    )

    recorder = ctx.unique_name("sim2real-xsvc-acmexp-rec-")
    spec = {
        "name": recorder,
        "roleARN": role_arn,
        "recordingGroup": {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "resourceTypes": [_CERT],
            "recordingStrategy": {"useOnly": "INCLUSION_BY_RESOURCE_TYPES"},
        },
    }
    # IAM gives no signal for when Config can assume a new role, so the first use retries.
    for attempt in range(10):
        try:
            _calm(lambda: cfg.put_configuration_recorder(ConfigurationRecorder=spec))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientPermissionsException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )
    channel = ctx.unique_name("sim2real-xsvc-acmexp-ch-")
    for attempt in range(10):
        try:
            _calm(lambda: cfg.put_delivery_channel(DeliveryChannel={"name": channel, "s3BucketName": bucket}))
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientDeliveryPolicyException" or attempt == 9:
                raise
            time.sleep(2.0 * (attempt + 1))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.delete_delivery_channel(DeliveryChannelName=channel),
            "NoSuchDeliveryChannelException",
        )
    )
    _calm(lambda: cfg.start_configuration_recorder(ConfigurationRecorderName=recorder))
    ctx.on_cleanup(
        _teardown(
            lambda: cfg.stop_configuration_recorder(ConfigurationRecorderName=recorder),
            "NoSuchConfigurationRecorderException",
        )
    )


def _pem_pair(days_left, host):
    """A self-signed certificate for host that stops being valid days_left days from now."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=days_left))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_cert = cert.public_bytes(serialization.Encoding.PEM)
    pem_key = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return pem_cert, pem_key


def _import(ctx, acm, days_left):
    host = f"{ctx.unique_name('exp')[-20:].lower()}.example.com"
    pem_cert, pem_key = _pem_pair(days_left, host)
    arn = acm.import_certificate(
        Certificate=pem_cert,
        PrivateKey=pem_key,
        Tags=[{"Key": "sim2real", "Value": "acm-config"}],
    )["CertificateArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: acm.delete_certificate(CertificateArn=a), "ResourceNotFoundException")
    )
    return arn


def _recorded_ids(cfg):
    ids = set()
    for page in cfg.get_paginator("list_discovered_resources").paginate(resourceType=_CERT):
        ids.update(r["resourceId"] for r in page["resourceIdentifiers"])
    return ids


def _verdicts(cfg, rule):
    found = {}
    pages = cfg.get_paginator("get_compliance_details_by_config_rule").paginate(
        ConfigRuleName=rule, ComplianceTypes=_ALL_VERDICTS
    )
    for page in pages:
        for row in page["EvaluationResults"]:
            qualifier = row["EvaluationResultIdentifier"]["EvaluationResultQualifier"]
            found[qualifier["ResourceId"]] = (qualifier["ResourceType"], row["ComplianceType"])
    return found


def _rule_gone(cfg, rule):
    try:
        cfg.describe_config_rules(ConfigRuleNames=[rule])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
            return True
        raise
    return False


def _delete_rule(cfg, rule):
    """DeleteConfigRule, waiting out a rule still evaluating, a bounded number of times."""
    for attempt in range(8):
        try:
            _calm(lambda: cfg.delete_config_rule(ConfigRuleName=rule))
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchConfigRuleException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(3.0 * (attempt + 1))


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:e2e",
    "plane:control",
    "resource:account-singleton:config-delivery-channel",
    "resource:account-singleton:config-recorder",
)
def run(ctx) -> None:
    """ACM_CERTIFICATE_EXPIRATION_CHECK needs no daysToExpiration: without it the rule flags a
    certificate 13 days from expiry and passes one 15 days out (14 by default), while
    daysToExpiration 30 flags both.

    Reference: https://docs.aws.amazon.com/config/latest/developerguide/acm-certificate-expiration-check.html
    """
    cfg = ctx.client("config")
    acm = ctx.client("acm")
    _hold_prior_recording(ctx, cfg)
    _start_recording_certificates(ctx, cfg, ctx.client("iam"), ctx.client("s3"))

    soon = _import(ctx, acm, 13)
    later = _import(ctx, acm, 15)
    _poll(
        ctx,
        lambda: _recorded_ids(cfg),
        lambda ids: {soon, later} <= ids,
        _DISCOVERY_BUDGET_S,
        "both imported certificates recorded by Config",
    )

    default_rule = ctx.unique_name("sim2real-xsvc-acmexp-default-")
    thirty_rule = ctx.unique_name("sim2real-xsvc-acmexp-thirty-")
    scope = {"ComplianceResourceTypes": [_CERT]}
    for rule, params in ((default_rule, None), (thirty_rule, json.dumps({"daysToExpiration": "30"}))):
        body = {
            "ConfigRuleName": rule,
            "Source": {"Owner": "AWS", "SourceIdentifier": _RULE_ID},
            "Scope": scope,
        }
        if params is not None:
            body["InputParameters"] = params
        ctx.on_cleanup(lambda r=rule: _delete_rule(cfg, r))
        _calm(lambda b=body: cfg.put_config_rule(ConfigRule=b, Tags=[{"Key": "sim2real", "Value": "acm-config"}]))

    _calm(lambda: cfg.start_config_rules_evaluation(ConfigRuleNames=[default_rule, thirty_rule]))
    stored = _calm(lambda: cfg.describe_config_rules(ConfigRuleNames=[default_rule]))["ConfigRules"][0]
    assert "InputParameters" not in stored or json.loads(stored["InputParameters"]) == {}, (
        f"a rule created without InputParameters reads back with {stored.get('InputParameters')!r}"
    )

    want_default = {soon: (_CERT, "NON_COMPLIANT"), later: (_CERT, "COMPLIANT")}
    _poll(
        ctx,
        lambda: _verdicts(cfg, default_rule),
        lambda v: {k: v.get(k) for k in want_default} == want_default,
        _VERDICT_BUDGET_S,
        f"default-threshold verdicts {want_default!r}",
    )

    want_thirty = {soon: (_CERT, "NON_COMPLIANT"), later: (_CERT, "NON_COMPLIANT")}
    _poll(
        ctx,
        lambda: _verdicts(cfg, thirty_rule),
        lambda v: {k: v.get(k) for k in want_thirty} == want_thirty,
        _VERDICT_BUDGET_S,
        f"30-day-threshold verdicts {want_thirty!r}",
    )

    rows = _calm(
        lambda: cfg.describe_compliance_by_config_rule(ConfigRuleNames=[default_rule, thirty_rule])
    )["ComplianceByConfigRules"]
    summary = {r["ConfigRuleName"]: r["Compliance"]["ComplianceType"] for r in rows}
    assert summary == {default_rule: "NON_COMPLIANT", thirty_rule: "NON_COMPLIANT"}, (
        f"DescribeComplianceByConfigRule gave {summary!r}"
    )

    for rule in (default_rule, thirty_rule):
        _delete_rule(cfg, rule)
    _poll(
        ctx,
        lambda: [r for r in (default_rule, thirty_rule) if not _rule_gone(cfg, r)],
        lambda left: left == [],
        _RULE_GONE_BUDGET_S,
        "both rules gone from DescribeConfigRules",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
