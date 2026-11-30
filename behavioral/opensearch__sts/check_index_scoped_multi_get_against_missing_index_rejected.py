"""index-scoped-multi-get-against-missing-index-rejected."""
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

CHECK = "index-scoped-multi-get-against-missing-index-rejected"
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
    domain_name = ctx.unique_name("sim2real-mgetx-")[:28].rstrip("-")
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


_ERROR_TYPE = "index_not_found_exception"


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An index-scoped multi-get against an index that was never created still answers
    HTTP 200, but its doc entry carries an index_not_found_exception naming that index and
    no found flag, while the same call scoped to an index that does exist returns found:true.
    """
    domain = _create_min_domain(ctx)
    base = ctx.endpoint_url(_wait_searchable(ctx, domain))
    _wait_data_plane_ready(ctx, base)

    present_index = "sim2real-mgetx-present"
    missing_index = "sim2real-mgetx-missing"
    doc_id = "present-1"
    source = {"company": "AnyCompany", "page": 1}

    status, put_result = _signed_request(
        ctx, "PUT", f"{base}/{present_index}/_doc/{doc_id}", body=source
    )
    assert status == 201, f"indexing the control document should return HTTP 201, got {status}: {put_result}"

    # Positive control: the same index-scoped _mget call succeeds against the index that exists.
    status, control_result = _signed_request(
        ctx, "POST", f"{base}/{present_index}/_mget", body={"ids": [doc_id]}
    )
    assert status == 200, f"_mget against an existing index should answer HTTP 200, got {status}: {control_result}"
    control_docs = control_result.get("docs")
    assert isinstance(control_docs, list) and len(control_docs) == 1, (
        f"expected exactly 1 doc, got {control_docs!r}"
    )
    assert control_docs[0].get("found") is True, f"control document must report found:true: {control_docs[0]!r}"
    assert control_docs[0].get("_source") == source, f"control document _source mismatch: {control_docs[0]!r}"

    status, missing_result = _signed_request(
        ctx, "POST", f"{base}/{missing_index}/_mget", body={"ids": [doc_id]}
    )
    assert status == 200, (
        f"_mget scoped to a never-created index still answers HTTP 200, got {status}: {missing_result}"
    )
    missing_docs = missing_result.get("docs")
    assert isinstance(missing_docs, list) and len(missing_docs) == 1, (
        f"expected exactly 1 doc entry, got {missing_docs!r}"
    )
    missing_doc = missing_docs[0]
    assert missing_doc.get("_index") == missing_index, f"doc _index mismatch: {missing_doc!r}"
    assert missing_doc.get("_id") == doc_id, f"doc _id mismatch: {missing_doc!r}"
    assert "found" not in missing_doc, f"a refused doc entry must carry no found flag: {missing_doc!r}"
    assert "_source" not in missing_doc, f"a refused doc entry must carry no _source: {missing_doc!r}"
    error = missing_doc.get("error")
    assert isinstance(error, dict), f"a refused doc entry must carry an error object: {missing_doc!r}"
    assert error.get("type") == _ERROR_TYPE, (
        f"expected error.type {_ERROR_TYPE!r}, got {error.get('type')!r}: {missing_doc!r}"
    )
    assert error.get("reason") == f"no such index [{missing_index}]", (
        f"expected error.reason naming the missing index, got {error.get('reason')!r}: {missing_doc!r}"
    )
    assert error.get("index") == missing_index, (
        f"error.index must name the missing index {missing_index!r}, got {error.get('index')!r}: {missing_doc!r}"
    )

    # The missing index must still be absent afterward: the refused doc created nothing.
    status, index_check = _signed_request(ctx, "GET", f"{base}/{missing_index}")
    assert status == 404, (
        f"the never-created index must still be absent after the refused _mget, got {status}: {index_check}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
