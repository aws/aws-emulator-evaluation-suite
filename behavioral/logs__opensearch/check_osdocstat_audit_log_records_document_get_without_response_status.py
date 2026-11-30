"""osdocstat-audit-log-records-document-get-without-response-status."""
from __future__ import annotations

# BUDGET. Declared internal deadlines, worst case:
#   CreateDomain throttle backoff                    ~6 min (12 bounded attempts)
#   domain reaches Processing=False with endpoint   _ACTIVE_DEADLINE_S  (measured ~930 s)
#   data-plane authorizer settles                   _DATA_PLANE_DEADLINE_S
#   audit events delivered to CloudWatch Logs       _DELIVERY_DEADLINE_S
# The >300 s declarations lift this suite's per-check ceiling to 1800 s.

import json
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

CHECK = "osdocstat-audit-log-records-document-get-without-response-status"
GROUP = "e2e"
SERVICES = ["logs", "opensearch"]

_ENGINE_VERSION = "OpenSearch_2.11"
_CLUSTER = {"InstanceType": "t3.small.search", "InstanceCount": 1}
_EBS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")
_ACTIVE_DEADLINE_S = 1500
_DATA_PLANE_DEADLINE_S = 300
_DELIVERY_DEADLINE_S = 900

#: What the security plugin's REST audit config must look like for a document GET to be recorded
#: at all: the plugin ships with AUTHENTICATED and GRANTED_PRIVILEGES disabled and audit off.
_AUDIT_PATCH = [
    {"op": "replace", "path": "/config/enabled", "value": True},
    {"op": "replace", "path": "/config/audit/enable_rest", "value": True},
    {"op": "replace", "path": "/config/audit/enable_transport", "value": True},
    {"op": "replace", "path": "/config/audit/disabled_rest_categories", "value": []},
    {"op": "replace", "path": "/config/audit/disabled_transport_categories", "value": []},
]
#: Fields that legitimately differ between any two audit records (time, routing, the request's
#: own identity). Everything ELSE is what a reader of the log could use to tell two GETs apart.
_VOLATILE = {
    "@timestamp", "audit_trace_task_id", "audit_request_remote_address", "audit_node_id",
    "audit_node_name", "audit_rest_request_headers", "audit_rest_request_params",
    "audit_rest_request_path", "audit_trace_doc_id", "audit_transport_headers",
}


@tags("axis:negative-delivery", "concern:data-plane", "concern:eventing", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A GET of an existing doc (200) and a missing one (404) each produce an AUTHENTICATED REST and
    a GRANTED_PRIVILEGES transport audit record, identical outside time/routing/id and carrying no
    status, response or code field: the audit proves the GET was authorised, not whether it found."""
    logs = ctx.client("logs")
    osc = ctx.client("opensearch")
    account, principal = _identity(ctx)
    domain_name = ctx.unique_name("sim2real-osds-")
    domain_arn = f"arn:aws:es:{ctx.region}:{account}:domain/{domain_name}"
    audit_group = ctx.unique_name("sim2real-osds-audit-")
    audit_arn = _granted_group(ctx, logs, audit_group, account, domain_arn)

    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    refused = _create(osc, {
        **_base_request(ctx, domain_name, account), **_fgac(principal),
        "LogPublishingOptions": {"AUDIT_LOGS": {"CloudWatchLogsLogGroupArn": audit_arn,
                                                "Enabled": True}},
    })
    assert refused is None, f"expected the audit-logging CreateDomain to be accepted, got {refused!r}"
    endpoint = _wait_active(osc, domain_name, _ACTIVE_DEADLINE_S)
    base = f"{ctx.endpoint_url(endpoint)}"
    _poll_until(lambda: _signed(ctx, "GET", f"{base}/")[0], lambda s: s == 200,
                timeout_s=_DATA_PLANE_DEADLINE_S, interval_s=10.0,
                description=f"the data plane at {base} answers GET / with 200")

    status, body = _signed(ctx, "PATCH", f"{base}/_opendistro/_security/api/audit", _AUDIT_PATCH)
    assert status == 200, f"expected the audit config PATCH to succeed, got {status}: {body!r}"
    status, cfg = _signed(ctx, "GET", f"{base}/_opendistro/_security/api/audit")
    audit_cfg = (cfg.get("config") or {}) if isinstance(cfg, dict) else {}
    assert status == 200 and audit_cfg.get("enabled") is True, (
        f"expected the audit config to read back enabled, got {status}: {cfg!r}"
    )
    assert audit_cfg.get("audit", {}).get("disabled_rest_categories") == [], (
        f"expected no disabled REST audit categories after the PATCH, got {audit_cfg!r}"
    )

    index = "changesets"
    present = ctx.unique_name("changeset-")
    missing = ctx.unique_name("changeset-")
    status, body = _signed(ctx, "PUT", f"{base}/{index}",
                           {"settings": {"number_of_shards": 1, "number_of_replicas": 0}})
    assert status == 200, f"expected PUT /{index} to create the index, got {status}: {body!r}"
    status, body = _signed(ctx, "PUT", f"{base}/{index}/_doc/{present}?refresh=true",
                           {"id": present, "status": "indexed"})
    assert status == 201, f"expected the seed document to be created, got {status}: {body!r}"

    # Positive control at the client: the two GETs really did differ.
    got_present = _signed(ctx, "GET", f"{base}/{index}/_doc/{present}")
    got_missing = _signed(ctx, "GET", f"{base}/{index}/_doc/{missing}")
    assert got_present[0] == 200 and got_present[1].get("found") is True, (
        f"expected GET of the seeded document to return 200 found=true, got {got_present!r}"
    )
    assert got_missing[0] == 404, f"expected GET of the missing document to return 404, got {got_missing!r}"

    def _records():
        return [r for r in _audit_records(logs, audit_group)
                if present in json.dumps(r) or missing in json.dumps(r)]

    def _complete(records) -> bool:
        kinds = {(_doc_of(r, present, missing), r.get("audit_category"), r.get("audit_request_layer"),
                  r.get("audit_rest_request_method") or r.get("audit_transport_request_type"))
                 for r in records}
        return {("present", "AUTHENTICATED", "REST", "GET"),
                ("missing", "AUTHENTICATED", "REST", "GET"),
                ("present", "GRANTED_PRIVILEGES", "TRANSPORT", "GetRequest"),
                ("missing", "GRANTED_PRIVILEGES", "TRANSPORT", "GetRequest"),
                ("present", "AUTHENTICATED", "REST", "PUT")} <= kinds

    records = _poll_until(_records, _complete, timeout_s=_DELIVERY_DEADLINE_S, interval_s=15.0,
                          description=(f"audit records for the PUT and both GETs reach "
                                       f"{audit_group}"))

    gets = {}
    for which in ("present", "missing"):
        rest = [r for r in records if _doc_of(r, present, missing) == which
                and r.get("audit_request_layer") == "REST"
                and r.get("audit_rest_request_method") == "GET"]
        transport = [r for r in records if _doc_of(r, present, missing) == which
                     and r.get("audit_request_layer") == "TRANSPORT"
                     and r.get("audit_transport_request_type") == "GetRequest"]
        assert len(rest) == 1, f"expected exactly 1 REST GET record for the {which} doc, got {rest!r}"
        assert len(transport) == 1, (
            f"expected exactly 1 GetRequest transport record for the {which} doc, got {transport!r}"
        )
        assert transport[0].get("audit_request_privilege") == "indices:data/read/get", (
            f"expected the {which} doc's transport record to name indices:data/read/get, got "
            f"{transport[0]!r}"
        )
        gets[which] = (rest[0], transport[0])

    for record in [r for pair in gets.values() for r in pair]:
        # Top-level fields only: the nested request-header map echoes client headers verbatim.
        leaky = [k for k in record
                 if any(w in k.lower() for w in ("status", "response", "code", "found", "result"))]
        assert leaky == [], (
            f"expected no audit record to carry a response status/result field, got {leaky!r} in "
            f"{record!r}"
        )
    for layer in (0, 1):
        a = {k: v for k, v in gets["present"][layer].items() if k not in _VOLATILE}
        b = {k: v for k, v in gets["missing"][layer].items() if k not in _VOLATILE}
        assert a == b, (
            f"expected the audit record of the 200 GET and the 404 GET to be indistinguishable "
            f"outside time/routing/id fields; 200 -> {a!r}, 404 -> {b!r}"
        )


# ===== inlined data-plane plumbing (self-contained) =====
def _doc_of(record: dict, present: str, missing: str):
    text = json.dumps(record)
    if present in text:
        return "present"
    if missing in text:
        return "missing"
    return None


def _audit_records(logs, group_name: str) -> list[dict]:
    """Every JSON audit record in the group, fully paginated. A FilterLogEvents page can be EMPTY
    while a nextToken is still present (measured on the first page of a populated group), so the
    first page is never the answer. The service's non-JSON probe events are skipped."""
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"logGroupName": group_name, "limit": 1000}
        if token:
            kwargs["nextToken"] = token
        resp = logs.filter_log_events(**kwargs)
        for event in resp["events"]:
            try:
                parsed = json.loads(event["message"])
            except ValueError:
                continue
            if isinstance(parsed, dict):
                out.append(parsed)
        token = resp.get("nextToken")
        if not token:
            return out


def _poll_until(probe, predicate, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _wait_active(osc, domain_name: str, timeout_s: float) -> str:
    status = _poll_until(
        lambda: osc.describe_domain(DomainName=domain_name)["DomainStatus"],
        lambda s: s.get("Processing") is False and bool(s.get("Endpoint")),
        timeout_s=timeout_s, interval_s=20.0,
        description=f"domain {domain_name} reaches Processing=False with an endpoint",
    )
    return status["Endpoint"]


def _signed(ctx, method: str, url: str, body=None):
    """SigV4 ('es') request to the domain's own endpoint -> (status, parsed body)."""
    creds = ctx.client("opensearch")._request_signer._credentials
    assert creds is not None, "expected ctx to wire credentials for signing data-plane requests"
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds.get_frozen_credentials(), "es", ctx.region).add_auth(aws_req)
    req = urllib.request.Request(url, data=data, method=method, headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            text = resp.read().decode()
            return resp.status, (json.loads(text) if text else {})
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")
        try:
            return exc.code, json.loads(text)
        except ValueError:
            return exc.code, {"raw": text}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AssertionError(f"signed {method} {url} did not complete: {type(exc).__name__}: {exc}")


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
