"""osdocstat-access-log-type-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-access-log-type-rejected"
GROUP = "rejection"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")
_LOG_TYPE_ENUM = "[INDEX_SLOW_LOGS, TASK_DETAILS_LOGS, ES_APPLICATION_LOGS, AUDIT_LOGS, SEARCH_SLOW_LOGS]"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain with LogPublishingOptions keyed ACCESS_LOGS or audit_logs is refused with
    ValidationException naming the enum it violates and creates no domain; the identical request
    keyed ES_APPLICATION_LOGS to the same granted group is accepted."""
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account = ctx.client("sts").get_caller_identity()["Account"]
    group_arn = _granted_group(ctx, logs, ctx.unique_name("sim2real-osds-acc-"), account,
                               f"arn:aws:es:{ctx.region}:{account}:domain/sim2real-osds-*")
    option = {"CloudWatchLogsLogGroupArn": group_arn, "Enabled": True}

    for bogus_key in ("ACCESS_LOGS", "audit_logs"):
        name = ctx.unique_name("sim2real-osds-")
        ctx.on_cleanup(lambda n=name: _delete_domain_quietly(osc, n))
        refused = _create(osc, {**_base_request(ctx, name, account),
                                "LogPublishingOptions": {bogus_key: dict(option)}})
        assert refused is not None, (
            f"expected CreateDomain with a LogPublishingOptions key {bogus_key!r} to be REJECTED, "
            f"but it was accepted"
        )
        want_refusal = (
            "ValidationException",
            f"1 validation error detected: Value '{{{bogus_key}=LogPublishingOption("
            f"cloudWatchLogsLogGroupArn={group_arn}, enabled=true)}}' at 'logPublishingOptions' "
            f"failed to satisfy constraint: Map keys must satisfy constraint: [Member must "
            f"satisfy enum value set: {_LOG_TYPE_ENUM}]",
        )
        assert refused == want_refusal, (
            f"expected {want_refusal!r} for log type {bogus_key!r}, got {refused!r}"
        )
        absent = _describe_error(osc, name)
        want_absent = ("ResourceNotFoundException", f"Domain not found: {name}")
        assert absent == want_absent, (
            f"expected no domain {name} after the refused create, DescribeDomain said {absent!r}"
        )

    # Positive control: identical request, a real key.
    name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, name))
    accepted = _create(osc, {**_base_request(ctx, name, account),
                             "LogPublishingOptions": {"ES_APPLICATION_LOGS": dict(option)}})
    assert accepted is None, f"expected ES_APPLICATION_LOGS to be accepted, got {accepted!r}"
    got = osc.describe_domain(DomainName=name)["DomainStatus"].get("LogPublishingOptions")
    assert got == {"ES_APPLICATION_LOGS": option}, (
        f"expected LogPublishingOptions to echo ES_APPLICATION_LOGS -> {group_arn}, got {got!r}"
    )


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
