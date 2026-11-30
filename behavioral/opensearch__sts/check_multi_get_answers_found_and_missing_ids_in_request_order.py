"""multi-get-answers-found-and-missing-ids-in-request-order."""
from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

CHECK = "multi-get-answers-found-and-missing-ids-in-request-order"
GROUP = "data-plane"
SERVICES = ["opensearch", "sts"]

ENGINE_VERSION = "OpenSearch_2.11"
# Smallest legal single-node topology: one t3.small.search data node, no dedicated
# cluster-manager nodes, no zone awareness, minimum gp3 volume.
MIN_CLUSTER_CONFIG = {
    "InstanceType": "t3.small.search",
    "InstanceCount": 1,
    "DedicatedMasterEnabled": False,
    "ZoneAwarenessEnabled": False,
}
MIN_EBS_OPTIONS = {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10}
_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded")


def _delete_domain_quietly(osc, domain_name: str) -> None:
    """Idempotent teardown: tolerate a domain that was never created or already deleted."""
    try:
        osc.delete_domain(DomainName=domain_name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
            raise


def _account_access_policy(ctx, domain_name: str) -> str:
    """Resource policy scoped to this account's own root principal only."""
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
            "Action": "es:*",
            "Resource": f"arn:aws:es:{ctx.region}:{account_id}:domain/{domain_name}/*",
        }],
    })


def _create_min_domain(ctx) -> str:
    osc = ctx.client("opensearch")
    domain_name = ctx.unique_name("sim2real-mget-")[:28].rstrip("-")
    # Registered BEFORE the create so a failure between create and registration never
    # leaves a running domain unreaped.
    ctx.on_cleanup(lambda: _delete_domain_quietly(osc, domain_name))
    kwargs = dict(
        DomainName=domain_name,
        EngineVersion=ENGINE_VERSION,
        ClusterConfig=dict(MIN_CLUSTER_CONFIG),
        EBSOptions=dict(MIN_EBS_OPTIONS),
        AccessPolicies=_account_access_policy(ctx, domain_name),
        TagList=[{"Key": "sim2real", "Value": domain_name}],
    )
    # CreateDomain is aggressively rate limited per account: jitter before every attempt,
    # then back off on throttling, inside a bounded retry loop rather than a bare wait.
    for attempt in range(12):
        time.sleep(random.uniform(0, 20.0) if attempt == 0 else 6.0 * attempt + random.uniform(0, 6.0))
        try:
            osc.create_domain(**kwargs)
            return domain_name
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
    raise AssertionError("CreateDomain still throttled after 12 attempts")


def _wait_searchable(ctx, domain_name: str, timeout_s: float = 1800.0) -> str:
    """Poll to Processing=False with a published Endpoint, on one budget and interval."""
    osc = ctx.client("opensearch")
    deadline = time.monotonic() + timeout_s
    last: dict = {}
    while time.monotonic() < deadline:
        try:
            last = osc.describe_domain(DomainName=domain_name)["DomainStatus"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
            time.sleep(2)
            continue
        if last.get("Processing") is False and last.get("Endpoint"):
            return last["Endpoint"]
        time.sleep(5)
    raise AssertionError(
        f"domain {domain_name} never became searchable within {timeout_s}s "
        f"(Processing={last.get('Processing')}, Endpoint={last.get('Endpoint')})"
    )


def _signed_request(ctx, method: str, url: str, *, body=None):
    """SigV4-signed ('es') HTTP request to a domain endpoint -> (status, parsed_json).

    Signs with the credentials ctx wired for this account, never boto3's ambient chain:
    signing as the wrong principal would make the domain's account-scoped policy 403 it.
    """
    signer_creds = ctx.client("opensearch")._request_signer._credentials
    if signer_creds is None:
        raise AssertionError("no AWS credentials available to sign OpenSearch data-plane requests")
    frozen = signer_creds.get_frozen_credentials()
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    aws_req = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(frozen, "es", ctx.region).add_auth(aws_req)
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


def _wait_data_plane_ready(ctx, base: str, timeout_s: float = 300.0) -> None:
    """A published Endpoint does not mean the data-plane authorizer has the access policy
    yet; signed requests can 403 for a while. Poll a cheap GET until that clears.
    """
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status, _ = _signed_request(ctx, "GET", f"{base}/")
        if status != 403:
            return
        time.sleep(2)
    raise AssertionError(f"domain data plane still 403 after {timeout_s}s (last status {status})")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Multi-get answers HTTP 200 with a docs array in request order: a stored id comes
    back found:true with its exact _source, an absent id comes back found:false with no
    _source -- both globally (POST /_mget) and scoped to the index (POST /<index>/_mget).
    """
    domain = _create_min_domain(ctx)
    base = ctx.endpoint_url(_wait_searchable(ctx, domain))
    _wait_data_plane_ready(ctx, base)

    index = "sim2real-mget-docs"
    stored_id = "stored-1"
    absent_id = "absent-1"
    source = {"company": "Example Corp", "page": 1}

    status, put_result = _signed_request(ctx, "PUT", f"{base}/{index}/_doc/{stored_id}", body=source)
    assert status == 201, f"indexing the document should return HTTP 201, got {status}: {put_result}"

    status, global_result = _signed_request(ctx, "POST", f"{base}/_mget", body={
        "docs": [
            {"_index": index, "_id": stored_id},
            {"_index": index, "_id": absent_id},
        ],
    })
    assert status == 200, f"global _mget should answer HTTP 200, got {status}: {global_result}"
    docs = global_result.get("docs")
    assert isinstance(docs, list) and len(docs) == 2, (
        f"expected exactly 2 docs preserving request order, got {docs!r}"
    )
    found_doc, missing_doc = docs

    assert found_doc.get("_index") == index, f"found doc _index mismatch: {found_doc!r}"
    assert found_doc.get("_id") == stored_id, f"found doc _id mismatch: {found_doc!r}"
    assert found_doc.get("found") is True, f"stored id must report found:true, got {found_doc!r}"
    assert found_doc.get("_source") == source, f"found doc _source must match exactly: {found_doc!r}"

    assert missing_doc.get("_index") == index, f"missing doc _index mismatch: {missing_doc!r}"
    assert missing_doc.get("_id") == absent_id, f"missing doc _id mismatch: {missing_doc!r}"
    assert missing_doc.get("found") is False, f"absent id must report found:false, got {missing_doc!r}"
    assert "_source" not in missing_doc, f"an absent id must carry no _source: {missing_doc!r}"

    status, scoped_result = _signed_request(ctx, "POST", f"{base}/{index}/_mget", body={
        "ids": [stored_id, absent_id],
    })
    assert status == 200, f"index-scoped _mget should answer HTTP 200, got {status}: {scoped_result}"
    scoped_docs = scoped_result.get("docs")
    assert isinstance(scoped_docs, list) and len(scoped_docs) == 2, (
        f"expected exactly 2 docs preserving request order, got {scoped_docs!r}"
    )
    scoped_found, scoped_missing = scoped_docs

    assert scoped_found.get("_index") == index, f"found doc _index mismatch: {scoped_found!r}"
    assert scoped_found.get("_id") == stored_id, f"found doc _id mismatch: {scoped_found!r}"
    assert scoped_found.get("found") is True, f"stored id must report found:true, got {scoped_found!r}"
    assert scoped_found.get("_source") == source, f"found doc _source must match exactly: {scoped_found!r}"

    assert scoped_missing.get("_index") == index, f"missing doc _index mismatch: {scoped_missing!r}"
    assert scoped_missing.get("_id") == absent_id, f"missing doc _id mismatch: {scoped_missing!r}"
    assert scoped_missing.get("found") is False, (
        f"absent id must report found:false, got {scoped_missing!r}"
    )
    assert "_source" not in scoped_missing, f"an absent id must carry no _source: {scoped_missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
