"""osdocstat-log-publishing-to-nonexistent-group-at-create-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-log-publishing-to-nonexistent-group-at-create-rejected"
GROUP = "rejection"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain whose LogPublishingOptions names a well-formed, nonexistent log group ARN is
    refused with ValidationException and creates no domain, because OpenSearch resolves the group
    against CloudWatch Logs at create time; it is accepted once that exact group exists, granted.
    """
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account = ctx.client("sts").get_caller_identity()["Account"]

    group_name = ctx.unique_name("sim2real-osds-late-")
    group_arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:{group_name}"
    listed = logs.describe_log_groups(logGroupNamePrefix=group_name)["logGroups"]
    assert listed == [], f"expected no log group {group_name} before the probe, got {listed!r}"
    option = {"SEARCH_SLOW_LOGS": {"CloudWatchLogsLogGroupArn": group_arn, "Enabled": True}}

    domain_name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    request = {**_base_request(ctx, domain_name, account), "LogPublishingOptions": option}
    refused = _create(osc, request)
    assert refused is not None, (
        f"expected CreateDomain publishing to the nonexistent group {group_arn} to be REJECTED, "
        f"but it was accepted"
    )
    want_refusal = ("ValidationException", "The specified CloudWatch Logs log group doesn't exist.")
    assert refused == want_refusal, (
        f"expected the nonexistent-log-group refusal {want_refusal!r}, got {refused!r}"
    )
    absent = _describe_error(osc, domain_name)
    want_absent = ("ResourceNotFoundException", f"Domain not found: {domain_name}")
    assert absent == want_absent, (
        f"expected no domain {domain_name} after the refused create, DescribeDomain said {absent!r}"
    )

    # Repair exactly the one thing: the group now exists, granted to this domain.
    made = _granted_group(ctx, logs, group_name, account,
                          f"arn:aws:es:{ctx.region}:{account}:domain/{domain_name}")
    assert made == group_arn, f"expected the created group ARN {group_arn}, got {made}"
    accepted = None
    for attempt in range(6):
        accepted = _create(osc, request)
        if accepted is None or accepted[0] != "ValidationException":
            break
        time.sleep(5.0 * (1 + attempt))  # bounded retry of the one refusal the repair lifts
    assert accepted is None, (
        f"expected the identical CreateDomain to be accepted once {group_name} exists, got "
        f"{accepted!r}"
    )
    got = osc.describe_domain(DomainName=domain_name)["DomainStatus"].get("LogPublishingOptions")
    assert got == option, f"expected LogPublishingOptions {option!r}, got {got!r}"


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
