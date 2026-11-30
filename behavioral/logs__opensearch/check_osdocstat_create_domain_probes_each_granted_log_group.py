"""osdocstat-create-domain-probes-each-granted-log-group."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "osdocstat-create-domain-probes-each-granted-log-group"
GROUP = "log-publishing"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")
_PROBE_STREAMS = ["cust-test-log-stream", "es-test-log-stream"]
_PROBE_MESSAGE = "Amazon OpenSearch Service created a test log event"


@tags("axis:happy-path", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """An accepted CreateDomain writes two probe streams (es-test-log-stream, cust-test-log-stream)
    into each granted LogPublishingOptions group before it has a node; a refused CreateDomain
    leaves only the caller-written cust-test-log-stream, since the missing grant blocks the write."""
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account, _principal = _identity(ctx)
    domain_name = ctx.unique_name("sim2real-osds-")
    domain_arn = f"arn:aws:es:{ctx.region}:{account}:domain/{domain_name}"
    app_group = ctx.unique_name("sim2real-osds-probe-app-")
    slow_group = ctx.unique_name("sim2real-osds-probe-slow-")
    app_arn = _granted_group(ctx, logs, app_group, account, domain_arn)
    slow_arn = _granted_group(ctx, logs, slow_group, account, domain_arn)
    bare_group = ctx.unique_name("sim2real-osds-probe-bare-")
    logs.create_log_group(logGroupName=bare_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=bare_group))
    bare_arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:{bare_group}"
    for group in (app_group, slow_group, bare_group):
        streams = _streams(logs, group)
        assert streams == [], f"expected the fresh group {group} to hold no streams, got {streams!r}"

    # Negative first: the ungranted group is refused, and nothing is written into it.
    refused_name = ctx.unique_name("sim2real-osds-")
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, refused_name))
    refused = _create(osc, {**_base_request(ctx, refused_name, account), "LogPublishingOptions": {
        "ES_APPLICATION_LOGS": {"CloudWatchLogsLogGroupArn": bare_arn, "Enabled": True}}})
    assert refused is not None and refused[0] == "ValidationException", (
        f"expected CreateDomain to the ungranted group {bare_group} to be refused with "
        f"ValidationException, got {refused!r}"
    )

    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    accepted = _create(osc, {**_base_request(ctx, domain_name, account), "LogPublishingOptions": {
        "ES_APPLICATION_LOGS": {"CloudWatchLogsLogGroupArn": app_arn, "Enabled": True},
        "SEARCH_SLOW_LOGS": {"CloudWatchLogsLogGroupArn": slow_arn, "Enabled": True},
    }})
    assert accepted is None, f"expected the granted CreateDomain to be accepted, got {accepted!r}"

    for group in (app_group, slow_group):
        # Streams and their events are two eventually-consistent views (measured: the streams
        # list before GetLogEvents returns the event), so one predicate polls both together.
        seen = _poll_until(lambda g=group: _stream_messages(logs, g),
                           lambda m: sorted(m) == _PROBE_STREAMS and all(m.values()),
                           timeout_s=180.0, interval_s=5.0,
                           description=f"group {group} holds the two probe streams with their events")
        for stream, messages in seen.items():
            assert messages == [_PROBE_MESSAGE], (
                f"expected {group}/{stream} to hold exactly one probe event {_PROBE_MESSAGE!r}, got "
                f"{messages!r}"
            )
    # The refused side, read after the accepted side has been proven written. The two probe
    # streams behave as if written by two different principals (inferred from their names and from
    # which one the missing grant suppresses, measured on real AWS): cust-test-log-stream on the
    # caller's side, es-test-log-stream as es.amazonaws.com through the group's policy. Without the
    # grant only the first lands, and the blocked second write is the ValidationException -- so the
    # ungranted group holds the caller-side probe and never the service's.
    bare_streams = _poll_until(lambda: _streams(logs, bare_group),
                               lambda s: "cust-test-log-stream" in s, timeout_s=120.0,
                               interval_s=5.0,
                               description=f"the caller-written probe stream reaches {bare_group}")
    assert bare_streams == ["cust-test-log-stream"], (
        f"expected the ungranted group {bare_group} to hold only the caller-written probe stream "
        f"after its refused CreateDomain (no es-test-log-stream: the service principal was never "
        f"allowed to write), got {bare_streams!r}"
    )


def _streams(logs, group: str) -> list[str]:
    names: list[str] = []
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        names.extend(s["logStreamName"] for s in page["logStreams"])
    return sorted(names)


def _stream_messages(logs, group: str) -> dict:
    return {
        stream: [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        for stream in _streams(logs, group)
    }


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_LABELS = {
    "AUDIT_LOGS": "audit",
    "ES_APPLICATION_LOGS": "application (error)",
    "SEARCH_SLOW_LOGS": "slow-search",
    "INDEX_SLOW_LOGS": "slow-index",
}


def _enabled_labels(options: dict) -> list[str]:
    """The solve's derivation: every LogPublishingOptions entry with Enabled true."""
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


def _describe_error(osc, domain_name: str) -> str:
    """The error code DescribeDomain raises for *domain_name*. A success is not a code: it raises,
    so an emulator that created the refused domain anyway cannot pass as a naming difference."""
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
