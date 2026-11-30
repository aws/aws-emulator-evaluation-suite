"""osdocstat-omitted-log-type-stays-absent-across-describe-apis."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-omitted-log-type-stays-absent-across-describe-apis"
GROUP = "log-publishing"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A domain created with AUDIT_LOGS and ES_APPLICATION_LOGS enabled, INDEX_SLOW_LOGS disabled,
    and SEARCH_SLOW_LOGS never supplied reports exactly those three keys -- no placeholder for the
    omitted type -- identically from DescribeDomain, DescribeDomainConfig and DescribeDomains.
    """
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account, principal = _identity(ctx)
    domain_name = ctx.unique_name("sim2real-osds-")
    domain_arn = f"arn:aws:es:{ctx.region}:{account}:domain/{domain_name}"
    audit_arn = _granted_group(ctx, logs, ctx.unique_name("sim2real-osds-cliaud-"), account,
                               domain_arn)
    app_arn = _granted_group(ctx, logs, ctx.unique_name("sim2real-osds-cliapp-"), account,
                             domain_arn)
    wanted = {
        "AUDIT_LOGS": {"CloudWatchLogsLogGroupArn": audit_arn, "Enabled": True},
        "ES_APPLICATION_LOGS": {"CloudWatchLogsLogGroupArn": app_arn, "Enabled": True},
        "INDEX_SLOW_LOGS": {"CloudWatchLogsLogGroupArn": app_arn, "Enabled": False},
    }
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    refused = _create(osc, {**_base_request(ctx, domain_name, account), **_fgac(principal),
                            "LogPublishingOptions": wanted})
    assert refused is None, f"expected CreateDomain to be accepted, got {refused!r}"

    single = osc.describe_domain(DomainName=domain_name)["DomainStatus"].get("LogPublishingOptions")
    assert single == wanted, (
        f"expected DescribeDomain to report exactly the three supplied log types with no "
        f"placeholder for the omitted SEARCH_SLOW_LOGS, got {single!r}"
    )
    config = osc.describe_domain_config(DomainName=domain_name)["DomainConfig"]
    configured = (config.get("LogPublishingOptions") or {}).get("Options")
    assert configured == wanted, (
        f"expected DescribeDomainConfig's Options to agree with DescribeDomain on the sparse map, "
        f"got {configured!r} vs {wanted!r}"
    )
    batch = osc.describe_domains(DomainNames=[domain_name])["DomainStatusList"]
    assert len(batch) == 1, f"expected exactly one domain back from DescribeDomains, got {batch!r}"
    batched = batch[0].get("LogPublishingOptions")
    assert batched == wanted, (
        f"expected the batch DescribeDomains read to agree with the single-domain reads on the "
        f"sparse map, got {batched!r}"
    )
    assert _enabled_labels(single) == ["application (error)", "audit"], (
        f"expected the enabled-log-type derivation over this sparse map to be exactly audit + "
        f"application, got {_enabled_labels(single)!r}"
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
