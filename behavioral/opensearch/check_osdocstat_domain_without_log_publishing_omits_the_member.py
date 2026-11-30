"""osdocstat-domain-without-log-publishing-omits-the-member."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-domain-without-log-publishing-omits-the-member"
GROUP = "log-publishing"
SERVICES = ["opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain created with no LogPublishingOptions omits the member from DescribeDomain (no key,
    no empty map, no disabled entries), while DescribeDomainConfig reports Options as an empty map.
    """
    osc = ctx.client("opensearch")
    account, _principal = _identity(ctx)
    domain_name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    refused = _create(osc, _base_request(ctx, domain_name, account))
    assert refused is None, f"expected a plain CreateDomain to be accepted, got {refused!r}"

    status = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
    assert status.get("DomainName") == domain_name, (
        f"expected DescribeDomain to answer for {domain_name}, got {status.get('DomainName')!r}"
    )
    assert "LogPublishingOptions" not in status, (
        f"expected DescribeDomain to OMIT LogPublishingOptions on a domain created without it, got "
        f"{status.get('LogPublishingOptions')!r}"
    )
    config = osc.describe_domain_config(DomainName=domain_name)["DomainConfig"]
    lpo = config.get("LogPublishingOptions")
    assert lpo is not None and lpo.get("Options") == {}, (
        f"expected DescribeDomainConfig LogPublishingOptions.Options to be an empty map, got {lpo!r}"
    )
    assert _enabled_labels(status.get("LogPublishingOptions") or {}) == [], (
        "expected the enabled-log-type derivation over an absent member to be empty"
    )


_LABELS = {
    "AUDIT_LOGS": "audit",
    "ES_APPLICATION_LOGS": "application (error)",
    "SEARCH_SLOW_LOGS": "slow-search",
    "INDEX_SLOW_LOGS": "slow-index",
}


def _enabled_labels(options: dict) -> list[str]:
    """Labels of every LogPublishingOptions entry with Enabled true."""
    return sorted(_LABELS.get(k, k) for k, v in (options or {}).items() if v.get("Enabled"))


def _identity(ctx) -> tuple[str, str]:
    """(account, an IAM principal ARN usable as the FGAC admin user). An assumed-role session ARN
    is mapped back to its role, which is the ARN form FGAC accepts for its admin user."""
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


def _describe_error(osc, domain_name: str) -> str:
    """The error code DescribeDomain raises for *domain_name*; a success raises instead, so a
    domain created despite the refusal cannot pass as a naming difference."""
    try:
        status = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(
        f"expected no domain {domain_name} after the refused create, but DescribeDomain returned "
        f"it: Created={status.get('Created')!r} Deleted={status.get('Deleted')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
