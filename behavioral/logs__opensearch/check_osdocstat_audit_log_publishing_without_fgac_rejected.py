"""osdocstat-audit-log-publishing-without-fgac-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-audit-log-publishing-without-fgac-rejected"
GROUP = "rejection"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain enabling AUDIT_LOGS on a domain WITHOUT fine-grained access control is refused
    with ValidationException and creates no domain; the identical request with advanced security
    (and the encryption + HTTPS it requires) is accepted and reports AUDIT_LOGS back."""
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account, principal = _identity(ctx)

    refused_name = ctx.unique_name("sim2real-osds-")
    accepted_name = ctx.unique_name("sim2real-osds-")
    group_arn = _granted_group(ctx, logs, ctx.unique_name("sim2real-osds-audit-"), account,
                               f"arn:aws:es:{ctx.region}:{account}:domain/sim2real-osds-*")
    audit = {"AUDIT_LOGS": {"CloudWatchLogsLogGroupArn": group_arn, "Enabled": True}}

    # Registered BEFORE the create: a target that wrongly accepts must not leak a domain.
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, refused_name))
    refused = _create(osc, {**_base_request(ctx, refused_name, account),
                            "LogPublishingOptions": audit})
    assert refused is not None, (
        f"expected CreateDomain with AUDIT_LOGS and no advanced security to be REJECTED, but it "
        f"was accepted"
    )
    want_refusal = (
        "ValidationException",
        "audit log publishing cannot be enabled as you do not have advanced security options "
        "configured.",
    )
    assert refused == want_refusal, f"expected {want_refusal!r}, got {refused!r}"
    absent = _describe_error(osc, refused_name)
    want_absent = ("ResourceNotFoundException", f"Domain not found: {refused_name}")
    assert absent == want_absent, (
        f"expected no domain {refused_name} after the refused create, DescribeDomain said "
        f"{absent!r}"
    )

    # Positive control: same group, same log option, advanced security on.
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, accepted_name))
    accepted = _create(osc, {**_base_request(ctx, accepted_name, account), **_fgac(principal),
                             "LogPublishingOptions": audit})
    assert accepted is None, (
        f"expected the same AUDIT_LOGS request WITH advanced security to be accepted, got "
        f"{accepted!r}"
    )
    got = osc.describe_domain(DomainName=accepted_name)["DomainStatus"].get("LogPublishingOptions")
    assert got == audit, f"expected LogPublishingOptions {audit!r} on {accepted_name}, got {got!r}"


def _identity(ctx) -> tuple[str, str]:
    """(account, an IAM principal ARN usable as the FGAC admin user). An assumed-role session ARN
    is mapped back to its role, which is the form the admin-user ARN option accepts."""
    ident = ctx.client("sts").get_caller_identity()
    arn = ident["Arn"]
    if ":assumed-role/" in arn:
        role = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
        arn = f"arn:aws:iam::{ident['Account']}:role/{role}"
    return ident["Account"], arn


def _base_request(ctx, domain_name: str, account: str) -> dict:
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "es:*",
            "Resource": f"arn:aws:es:{ctx.region}:{account}:domain/{domain_name}/*",
        }],
    }
    return {
        "DomainName": domain_name,
        "EngineVersion": _ENGINE_VERSION,
        "ClusterConfig": dict(_CLUSTER),
        "EBSOptions": dict(_EBS),
        "AccessPolicies": json.dumps(policy),
        "TagList": [{"Key": "sim2real", "Value": CHECK}],
    }


def _fgac(principal: str) -> dict:
    return {
        "EncryptionAtRestOptions": {"Enabled": True},
        "NodeToNodeEncryptionOptions": {"Enabled": True},
        "DomainEndpointOptions": {"EnforceHTTPS": True},
        "AdvancedSecurityOptions": {
            "Enabled": True,
            "InternalUserDatabaseEnabled": False,
            "MasterUserOptions": {"MasterUserARN": principal},
        },
    }


def _granted_group(ctx, logs, group_name: str, account: str, domain_arn: str) -> str:
    """Create a log group whose own resource policy lets es.amazonaws.com write into it, for this
    domain only. Returns the bare group ARN (LogPublishingOptions takes it without ':*')."""
    logs.create_log_group(logGroupName=group_name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group_name))
    arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:{group_name}"
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "es.amazonaws.com"},
            "Action": ["logs:PutLogEvents", "logs:CreateLogStream"],
            "Resource": f"{arn}:*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account},
                          "ArnLike": {"aws:SourceArn": domain_arn}},
        }],
    }
    logs.put_resource_policy(resourceArn=arn, policyDocument=json.dumps(doc))
    ctx.on_cleanup(lambda: _delete_group_policy(logs, arn))
    return arn


def _delete_group_policy(logs, arn: str) -> None:
    """A resource-scoped policy is deleted against its current revision id."""
    for p in logs.describe_resource_policies(resourceArn=arn, policyScope="RESOURCE")[
        "resourcePolicies"
    ]:
        logs.delete_resource_policy(resourceArn=arn, expectedRevisionId=p["revisionId"])


def _create(osc, request: dict):
    """CreateDomain(**request) -> None when accepted, else (code, message). Only throttling is
    retried: it is our call rate, not the service's verdict on the request."""
    last = None
    for attempt in range(12):
        try:
            osc.create_domain(**request)
            return None
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last in _THROTTLE_CODES:
                time.sleep(5.0 * (1 + attempt))
                continue
            return last, exc.response["Error"].get("Message", "")
    raise AssertionError(f"CreateDomain still throttled after 12 attempts (last {last!r})")


def _delete_domain_quietly(osc, domain_name: str) -> None:
    """Idempotent teardown; DeleteDomain is asynchronous. Only not-found is swallowed."""
    try:
        osc.delete_domain(DomainName=domain_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _describe_error(osc, domain_name: str) -> tuple[str, str]:
    """The (code, message) DescribeDomain raises for *domain_name*. A success is not a code: it
    raises, so an emulator that created the refused domain anyway cannot pass as a naming
    difference."""
    try:
        status = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        f"expected no domain {domain_name} after the refused create, but DescribeDomain returned "
        f"it: Created={status.get('Created')!r} Deleted={status.get('Deleted')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
