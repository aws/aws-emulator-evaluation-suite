"""deploy-cfn-certificate-validation-domain-change-replaces-certificate."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-certificate-validation-domain-change-replaces-certificate"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

CA_ARN = re.compile(
    r"^arn:(aws[a-z-]*):acm-pca:[a-z0-9-]+:[0-9]{12}:certificate-authority/[0-9a-f-]{36}$")
CERT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:certificate/[0-9a-f-]{36}$")
SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _budget(ctx, default_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 120.0))


def _until(read, ready, budget_s: float, what: str):
    """Return read() once ready(value) holds; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last {value!r}")
        time.sleep(2)


def _csr_or_none(pca, ca_arn: str):
    try:
        return pca.get_certificate_authority_csr(CertificateAuthorityArn=ca_arn)["Csr"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("RequestInProgressException", "InvalidStateException"):
            return None
        raise


def _issued_or_none(pca, ca_arn: str, cert_arn: str):
    try:
        return pca.get_certificate(CertificateAuthorityArn=ca_arn, CertificateArn=cert_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "RequestInProgressException":
            return None
        raise


def _retire_ca(pca, ca_arn: str) -> None:
    """Disable an active CA, then schedule its deletion at the shortest window."""
    try:
        status = pca.describe_certificate_authority(
            CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"]
        if status == "DELETED":
            return
        if status == "ACTIVE":
            pca.update_certificate_authority(CertificateAuthorityArn=ca_arn, Status="DISABLED")
        pca.delete_certificate_authority(CertificateAuthorityArn=ca_arn,
                                         PermanentDeletionTimeInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _root_ca(ctx, pca) -> str:
    """An ACTIVE general-purpose root CA, its own self-signed certificate imported."""
    ca_arn = pca.create_certificate_authority(
        CertificateAuthorityConfiguration={
            "KeyAlgorithm": "RSA_2048",
            "SigningAlgorithm": "SHA256WITHRSA",
            "Subject": {"CommonName": f"{ctx.unique_name('sim2real-root')}.example.com"[:64]},
        },
        CertificateAuthorityType="ROOT",
        UsageMode="GENERAL_PURPOSE",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateAuthorityArn"]
    ctx.on_cleanup(lambda: _retire_ca(pca, ca_arn))
    match = CA_ARN.match(ca_arn)
    assert match, f"CreateCertificateAuthority returned an ARN of unexpected shape: {ca_arn!r}"

    csr = _until(lambda: _csr_or_none(pca, ca_arn), bool, 120, "the CA's CSR")
    root_arn = pca.issue_certificate(
        CertificateAuthorityArn=ca_arn,
        Csr=csr.encode(),
        SigningAlgorithm="SHA256WITHRSA",
        TemplateArn=f"arn:{match.group(1)}:acm-pca:::template/RootCACertificate/V1",
        Validity={"Value": 5, "Type": "YEARS"},
    )["CertificateArn"]
    issued = _until(lambda: _issued_or_none(pca, ca_arn, root_arn), bool, 120,
                    "the root certificate")
    pca.import_certificate_authority_certificate(
        CertificateAuthorityArn=ca_arn, Certificate=issued["Certificate"].encode())
    _until(lambda: pca.describe_certificate_authority(
        CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"],
        lambda s: s == "ACTIVE", 120, "CA status ACTIVE")
    return ca_arn


def _template(domain: str, validation_domain: str, tier: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"IssuerArn": {"Type": "String"}},
        "Resources": {
            "Certificate": {
                "Type": "AWS::CertificateManager::Certificate",
                "Properties": {
                    "DomainName": domain,
                    "DomainValidationOptions": [
                        {"DomainName": domain, "ValidationDomain": validation_domain},
                    ],
                    "CertificateAuthorityArn": {"Ref": "IssuerArn"},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": tier}],
                },
            },
        },
    })


def _settle(cfn, stack_name: str, token: str, budget_s: float) -> str:
    """The terminal status of the operation started with ``token``; an earlier one never answers."""
    def own_terminal():
        events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
        return next((e["ResourceStatus"] for e in events
                     if e["LogicalResourceId"] == stack_name
                     and e.get("ClientRequestToken") == token
                     and e["ResourceStatus"] in SETTLED), None)
    status = _until(own_terminal, bool, budget_s, "this operation's terminal stack event")
    _until(lambda: cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"],
           lambda s: s == status, 60, f"stack status {status}")
    return status


def _delete_stack(cfn, stack_name: str) -> None:
    cfn.delete_stack(StackName=stack_name)
    deadline = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended in {status!r}")
        time.sleep(2)


def _physical_id(cfn, stack_name: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack_name, LogicalResourceId="Certificate")
    return detail["StackResourceDetail"]["PhysicalResourceId"]


def _validation_domains(cert: dict) -> dict:
    return {o["DomainName"]: o.get("ValidationDomain") for o in cert["DomainValidationOptions"]}


def _tags_of(acm, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in acm.list_tags_for_certificate(CertificateArn=arn)["Tags"]}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that changes a Certificate's DomainValidationOptions issues a new certificate
    and deletes the old one, while a tag-only update keeps the same certificate.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-certificatemanager-certificate.html
    """
    cfn = ctx.client("cloudformation")
    acm = ctx.client("acm")
    pca = ctx.client("acm-pca")

    ca_arn = _root_ca(ctx, pca)

    parent = f"{ctx.unique_name('sim2real-dvo')}.example.com".lower()
    domain = f"portal.{parent}"
    params = [{"ParameterKey": "IssuerArn", "ParameterValue": ca_arn}]

    stack_name = ctx.unique_name("sim2real-xsvc-dvo-stack-")
    token = str(uuid.uuid4())
    cfn.create_stack(StackName=stack_name, TemplateBody=_template(domain, domain, "first"),
                     Parameters=params, Tags=[{"Key": "sim2real", "Value": CHECK}],
                     ClientRequestToken=token)
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_name))
    status = _settle(cfn, stack_name, token, _budget(ctx, 420))
    assert status == "CREATE_COMPLETE", f"stack create ended in {status!r}"

    original = _physical_id(cfn, stack_name)
    assert CERT_ARN.match(original), f"Certificate physical id has unexpected shape: {original!r}"
    first = acm.describe_certificate(CertificateArn=original)["Certificate"]
    assert (first["Status"], first["Type"]) == ("ISSUED", "PRIVATE"), (
        f"the stack's certificate reads Status={first['Status']!r} Type={first['Type']!r}"
    )
    assert _validation_domains(first) == {domain: domain}, (
        f"certificate DomainValidationOptions {first['DomainValidationOptions']!r}"
    )

    token = str(uuid.uuid4())
    cfn.update_stack(StackName=stack_name, TemplateBody=_template(domain, domain, "second"),
                     Parameters=params, ClientRequestToken=token)
    status = _settle(cfn, stack_name, token, _budget(ctx, 300))
    assert status == "UPDATE_COMPLETE", f"tag-only update ended in {status!r}"
    assert _physical_id(cfn, stack_name) == original, (
        "a tag-only update must keep the same certificate, got a new physical id"
    )
    assert _tags_of(acm, original).get("tier") == "second", (
        f"certificate tags after the in-place update: {_tags_of(acm, original)!r}"
    )

    token = str(uuid.uuid4())
    cfn.update_stack(StackName=stack_name, TemplateBody=_template(domain, parent, "second"),
                     Parameters=params, ClientRequestToken=token)
    status = _settle(cfn, stack_name, token, _budget(ctx, 420))
    assert status == "UPDATE_COMPLETE", f"DomainValidationOptions update ended in {status!r}"
    replacement = _physical_id(cfn, stack_name)
    assert CERT_ARN.match(replacement), f"replacement physical id shape: {replacement!r}"
    assert replacement != original, "changing DomainValidationOptions kept the same certificate"
    fresh = acm.describe_certificate(CertificateArn=replacement)["Certificate"]
    assert (fresh["Status"], fresh["DomainName"]) == ("ISSUED", domain), (
        f"replacement reads Status={fresh['Status']!r} DomainName={fresh['DomainName']!r}"
    )
    assert _validation_domains(fresh) == {domain: parent}, (
        f"replacement DomainValidationOptions {fresh['DomainValidationOptions']!r}"
    )

    try:
        acm.describe_certificate(CertificateArn=original)
        raise AssertionError("the replaced certificate is still describable after UPDATE_COMPLETE")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "ResourceNotFoundException", (
            f"describing the replaced certificate returned {code!r}"
        )
        message = exc.response["Error"]["Message"]
        assert message == f"Could not find certificate {original}.", (
            f"not-found message differs: {message.replace(original, '<arn>')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
