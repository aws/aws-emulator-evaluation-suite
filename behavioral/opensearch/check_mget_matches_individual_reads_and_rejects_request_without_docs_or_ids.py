"""mget-matches-individual-reads-and-rejects-request-without-docs-or-ids."""
from __future__ import annotations

import random
import ssl
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "mget-matches-individual-reads-and-rejects-request-without-docs-or-ids"
GROUP = "data-plane"
SERVICES = ["opensearch"]

_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")

MIN_CLUSTER_CONFIG = {
    "InstanceType": "t3.small.search",
    "InstanceCount": 1,
}

MIN_EBS_OPTIONS = {
    "EBSEnabled": True,
    "VolumeType": "gp3",
    "VolumeSize": 10,
}

ENGINE_VERSION = "OpenSearch_2.11"

DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_json_request(ctx, method: str, url: str, body=None):
    """Send a SigV4-signed ('es') HTTPS request to a domain endpoint.

    Signs with botocore and sends with stdlib urllib. Returns (status_code, parsed_json).
    """
    import json as _json
    import urllib.error
    import urllib.request

    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    signer_creds = ctx.client("opensearch")._request_signer._credentials
    if signer_creds is None:
        raise AssertionError("no AWS credentials available to sign OpenSearch data-plane requests")
    frozen = signer_creds.get_frozen_credentials()

    data = _json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(frozen, "es", ctx.region).add_auth(aws_req)

    req = urllib.request.Request(url, data=data, method=method, headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            raw = resp.read().decode()
            return resp.status, (_json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            parsed = _json.loads(raw)
        except ValueError:
            parsed = {"raw": raw}
        return exc.code, parsed
    except (urllib.error.URLError, OSError) as exc:
        raise AssertionError(
            f"{DATAPLANE_MARKER}: signed {method} to the domain endpoint did not complete: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


def _searchable_domain_access_policy(ctx, domain_name: str) -> str:
    """An access policy allowing the caller's own account to use the data plane."""
    import json as _json

    account_id = ctx.account
    arn = f"arn:aws:es:{ctx.region}:{account_id}:domain/{domain_name}"
    return _json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
            "Action": "es:*",
            "Resource": f"{arn}/*",
        }],
    })


def _wait_domain_searchable(ctx, domain_name: str, timeout_s: float = 1800):
    """Poll until the domain is done Processing AND has published an Endpoint."""
    osc = ctx.client("opensearch")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            status = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
            time.sleep(2)
            continue
        last = status
        if status.get("Processing") is False and status.get("Endpoint"):
            return status["Endpoint"]
        time.sleep(2)
    detail = (
        f"domain {domain_name} never became searchable within {timeout_s}s "
        f"(last Processing={last.get('Processing') if last else '?'}, "
        f"Endpoint={last.get('Endpoint') if last else '?'})"
    )
    raise AssertionError(detail)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Multi-get answers 200 with docs in request order, found entries carrying
    their exact source and absent entries without one, globally and per-index;
    a request naming neither docs nor ids is rejected 400 with a validation error.
    """
    osc = ctx.client("opensearch")

    domain_name = ctx.unique_name("sim2real-behav-os-")[:28].rstrip("-")
    for _attempt in range(12):
        try:
            osc.create_domain(
                DomainName=domain_name,
                EngineVersion=ENGINE_VERSION,
                ClusterConfig=dict(MIN_CLUSTER_CONFIG),
                EBSOptions=dict(MIN_EBS_OPTIONS),
                AccessPolicies=_searchable_domain_access_policy(ctx, domain_name),
                TagList=[{"Key": "sim2real:managed", "Value": "true"}],
            )
            break
        except ClientError as _e:
            if _e.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
            time.sleep(6.0 * (1 + _attempt) + random.uniform(0, 6.0))
    else:
        raise AssertionError("still throttled after 12 attempts")
    ctx.on_cleanup(_teardown(lambda: osc.delete_domain(DomainName=domain_name),
                             "ResourceNotFoundException"))

    endpoint = _wait_domain_searchable(ctx, domain_name)
    base = ctx.endpoint_url(endpoint)
    _dp_deadline = time.monotonic() + 300
    while time.monotonic() < _dp_deadline:
        _st, _ = _signed_json_request(ctx, "GET", f"{base}/")
        if _st != 403:
            break
        time.sleep(2)

    index = ctx.unique_name("sim2real-behav-idx-")
    stored_id = "1"
    absent_id = "missing-doc"
    doc = {"title": "sim2real", "marker": domain_name}

    status, _ = _signed_json_request(ctx, "PUT", f"{base}/{index}/_doc/{stored_id}", doc)
    assert status == 201, f"the first PUT of _doc/{stored_id} into a new index must answer 201, got HTTP {status}"
    status, _ = _signed_json_request(ctx, "POST", f"{base}/{index}/_refresh")
    assert status == 200, f"index refresh failed with HTTP {status}"

    # Independent individual read: the stored document is retrievable with its exact source
    # before multi-get is exercised, so a later multi-get failure cannot be blamed on indexing.
    status, got = _signed_json_request(ctx, "GET", f"{base}/{index}/_doc/{stored_id}")
    assert status == 200 and got.get("found") is True, (
        f"GET _doc/{stored_id} expected 200 found:true, got HTTP {status}: {got}"
    )
    assert got.get("_source") == doc, f"GET _doc/{stored_id} _source expected {doc}, got {got.get('_source')}"

    def _assert_mget_docs(docs, where: str):
        assert isinstance(docs, list) and len(docs) == 2, f"{where}: expected 2 docs, got {docs!r}"
        first, second = docs
        assert first.get("_id") == stored_id and first.get("found") is True, (
            f"{where}: first entry expected _id={stored_id!r} found:true, got {first!r}"
        )
        assert first.get("_source") == doc, (
            f"{where}: first entry _source expected {doc}, got {first.get('_source')!r}"
        )
        assert second.get("_id") == absent_id and second.get("found") is False, (
            f"{where}: second entry expected _id={absent_id!r} found:false, got {second!r}"
        )
        assert "_source" not in second, f"{where}: absent entry carried a _source: {second!r}"

    # Global multi-get: the index is named per-doc.
    body = {"docs": [{"_index": index, "_id": stored_id}, {"_index": index, "_id": absent_id}]}
    status, result = _signed_json_request(ctx, "POST", f"{base}/_mget", body)
    assert status == 200, f"global _mget failed with HTTP {status}: {result}"
    _assert_mget_docs(result.get("docs"), "global _mget")

    # Index-scoped multi-get: the index is in the path, ids are bare.
    body = {"ids": [stored_id, absent_id]}
    status, result = _signed_json_request(ctx, "POST", f"{base}/{index}/_mget", body)
    assert status == 200, f"index-scoped _mget failed with HTTP {status}: {result}"
    _assert_mget_docs(result.get("docs"), "index-scoped _mget")

    # Negative: a global multi-get naming neither docs nor ids is a validation failure, not a
    # silent 200 with an empty result and not a routing failure that bypasses validation.
    status, result = _signed_json_request(ctx, "POST", f"{base}/_mget", {})
    err = result.get("error") if isinstance(result, dict) else None
    assert status == 400 and isinstance(err, dict) and err.get("type") == "action_request_validation_exception", (
        f"_mget with neither docs nor ids expected HTTP 400 action_request_validation_exception, "
        f"got HTTP {status}: {result}"
    )
    assert err.get("reason") == "Validation Failed: 1: no documents to get;", (
        f"_mget with neither docs nor ids expected the no-documents-to-get reason, got {err.get('reason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
