"""osdocstat-ungranted-group-rejected-until-account-policy-grants."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-ungranted-group-rejected-until-account-policy-grants"
GROUP = "rejection"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control", "resource:account-singleton:logs-resource-policy")
def run(ctx) -> None:
    """CreateDomain publishing to an ungranted log group is refused with ValidationException;
    once an ACCOUNT-scoped CloudWatch Logs resource policy (PutResourcePolicy by policyName, no
    resourceArn) grants es.amazonaws.com on that group, the identical request is accepted."""
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account = ctx.client("sts").get_caller_identity()["Account"]

    group_name = ctx.unique_name("sim2real-osds-acct-")
    logs.create_log_group(logGroupName=group_name, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=group_name))
    group_arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:{group_name}"
    option = {"ES_APPLICATION_LOGS": {"CloudWatchLogsLogGroupArn": group_arn, "Enabled": True}}

    domain_name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    request = {**_base_request(ctx, domain_name, account), "LogPublishingOptions": option}
    refused = _create(osc, request)
    assert refused is not None, (
        f"expected CreateDomain publishing to the ungranted group {group_name} to be REJECTED, "
        f"but it was accepted"
    )
    want_refusal = (
        f"The Resource Access Policy specified for the CloudWatch Logs log group {group_name} does "
        "not grant sufficient permissions for Amazon OpenSearch Service to create a log stream. "
        "Please check the Resource Access Policy."
    )
    assert refused == ("ValidationException", want_refusal), (
        f"expected ('ValidationException', {want_refusal!r}) for an ungranted log group, got "
        f"{refused!r}"
    )
    absent = _describe_error(osc, domain_name)
    want_absent = ("ResourceNotFoundException", f"Domain not found: {domain_name}")
    assert absent == want_absent, (
        f"expected no domain {domain_name} after the refused create, DescribeDomain said {absent!r}"
    )

    policy_name = ctx.unique_name("sim2real-osds-acct-")
    logs.put_resource_policy(policyName=policy_name, policyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "es.amazonaws.com"},
            "Action": ["logs:PutLogEvents", "logs:CreateLogStream"],
            "Resource": f"{group_arn}:*",
        }],
    }))
    ctx.on_cleanup(lambda: logs.delete_resource_policy(policyName=policy_name))
    names = [p["policyName"] for p in logs.describe_resource_policies()["resourcePolicies"]]
    assert policy_name in names, (
        f"expected the account-scoped policy {policy_name} to be listed, got {names!r}"
    )

    accepted = None
    for attempt in range(6):
        accepted = _create(osc, request)
        if accepted is None or accepted[0] != "ValidationException":
            break
        time.sleep(5.0 * (1 + attempt))  # bounded retry of the one refusal the grant lifts
    assert accepted is None, (
        f"expected the identical CreateDomain to be accepted once the account policy grants "
        f"es.amazonaws.com, got {accepted!r}"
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
