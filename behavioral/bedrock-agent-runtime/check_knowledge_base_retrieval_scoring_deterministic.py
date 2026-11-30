"""knowledge-base-retrieval-scoring-deterministic."""
from __future__ import annotations

import json
import math
import time
from urllib.parse import urlsplit

from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "knowledge-base-retrieval-scoring-deterministic"
GROUP = "server-side"
SERVICES = ["bedrock-agent-runtime"]

_EMBED_MODEL_ID = "amazon.titan-embed-text-v2:0"
_EMBED_DIM = 1024
_VECTOR_FIELD = "vector_field"
_TEXT_FIELD = "text_field"
_METADATA_FIELD = "metadata_field"
_INDEX_NAME = "sim2real-kb-index"
#: OpenSearch Serverless collection creation typically takes several minutes; BatchGetCollection
#: reports CREATING until ACTIVE, and the bound covers the slowest creations seen on real AWS.
_COLLECTION_ACTIVE_TIMEOUT_S = 900.0
#: A new data access or network policy takes up to a few minutes to be enforced, so a data-plane
#: 403 (data access) or 401 (network) inside this window is propagation, and after it a denial.
_ACCESS_POLICY_PROPAGATION_S = 300.0
#: A new collection's endpoint name can take minutes to resolve after the collection is ACTIVE.
_ENDPOINT_RESOLVE_TIMEOUT_S = 300.0
#: An acknowledged index create becomes visible to HEAD /<index> after a short lag.
_INDEX_VISIBLE_TIMEOUT_S = 120.0
#: Retrieve scores are float32 similarities; identical queries agree to a few float32 ulps.
_SCORE_REL_TOL = 1e-6

_QUERY = "What is the refund policy?"
_DOCS = {
    "refund-policy-30-days.txt": (
        "Our refund policy allows returns within 30 days of purchase for a full refund."
    ),
    "refund-policy-store-credit.txt": (
        "Our refund policy also offers store credit for returns made after the 30 day window."
    ),
    "company-history.txt": "The company was founded in 1998 and specializes in outdoor equipment.",
    "shipping-times.txt": (
        "Shipping typically takes 3 to 5 business days within the continental United States."
    ),
    "support-hours.txt": "Customer support is available 24/7 via phone, email, and live chat.",
}


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """Identical Retrieve calls on a populated knowledge base return the same ranking and scores,
    and the ranking is real semantic relevance: a refund-policy query ranks a refund-policy
    document first."""
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection

    region = ctx.region
    sts = ctx.client("sts")
    identity = sts.get_caller_identity()
    caller_arn = _policy_principal(ctx, identity["Arn"])

    bucket_name, bucket_arn = _create_data_bucket(ctx)
    # Bedrock reads and writes the collection as the KB role. The role is created first so the
    # data access policy names its returned ARN before the collection exists, and its
    # propagation runs while the collection is CREATING.
    role_name = ctx.unique_name("sim2real-kbrole-")
    kb_role_arn = _create_kb_role(ctx, role_name)
    collection_name, collection_arn, endpoint = _create_opensearch_collection(ctx, kb_role_arn, caller_arn)
    _put_kb_role_policy(ctx, region, collection_arn, bucket_arn, role_name)

    # Sign as ctx.client signs: a runner may hold that identity in a session, not as keys.
    frozen = ctx.client("opensearchserverless")._request_signer._credentials.get_frozen_credentials()
    creds = Credentials(frozen.access_key, frozen.secret_key, frozen.token)
    auth = AWSV4SignerAuth(creds, region, "aoss")
    # The collection endpoint at the target's scheme, host and port; the route headers name the
    # collection when the target serves it at its own endpoint.
    route_url, route_headers = ctx.endpoint_route(endpoint)
    route = urlsplit(route_url)
    secure = route.scheme == "https"
    verify = ctx.http_verify
    _wait_resolvable(route.hostname, route.port or (443 if secure else 80))
    aoss_client = OpenSearch(
        hosts=[{"host": route.hostname, "port": route.port or (443 if secure else 80)}],
        http_auth=auth,
        use_ssl=secure,
        verify_certs=verify is not False,
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=30,
    )
    _create_vector_index(aoss_client)

    bedrock_agent = ctx.client("bedrock-agent")
    embedding_model_arn = f"arn:aws:bedrock:{region}::foundation-model/{_EMBED_MODEL_ID}"
    kb_id = _create_knowledge_base_with_retry(
        bedrock_agent,
        name=ctx.unique_name("sim2real-kb-"),
        role_arn=kb_role_arn,
        embedding_model_arn=embedding_model_arn,
        collection_arn=collection_arn,
    )
    ctx.on_cleanup(lambda: _teardown_knowledge_base(bedrock_agent, kb_id))
    _wait_kb_status(ctx, kb_id, {"ACTIVE"})

    data_source_id = bedrock_agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-ds-"),
        dataSourceConfiguration={"type": "S3", "s3Configuration": {"bucketArn": bucket_arn}},
    )["dataSource"]["dataSourceId"]

    ingestion_job_id = _start_ingestion_job_with_retry(bedrock_agent, kb_id, data_source_id)
    job = _wait_ingestion_complete(bedrock_agent, kb_id, data_source_id, ingestion_job_id)
    stats = job.get("statistics", {})
    assert stats.get("numberOfNewDocumentsIndexed") == len(_DOCS) and stats.get("numberOfDocumentsFailed") == 0, (
        f"ingestion did not index every source document exactly once: {stats}"
    )
    corpus_uris = {f"s3://{bucket_name}/{key}" for key in _DOCS}

    client = ctx.client("bedrock-agent-runtime")

    def _retrieve() -> list[dict]:
        resp = client.retrieve(
            knowledgeBaseId=kb_id,
            retrievalQuery={"text": _QUERY},
            retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": len(_DOCS)}},
        )
        return resp["retrievalResults"]

    def _key(result: dict) -> str:
        loc = result.get("location", {})
        # Identify a result by its source location, which is stable across calls
        # regardless of any non-semantic field ordering.
        return repr(sorted(loc.items())) if isinstance(loc, dict) else repr(loc)

    def _uris(results: list[dict]) -> set[str]:
        return {r.get("location", {}).get("s3Location", {}).get("uri", "") for r in results}

    # IngestionJob COMPLETE means the source is durably ingested; it does not mean the vector
    # index has finished converging: right after COMPLETE a Retrieve can return only part of the
    # documents, whose top hit is then whatever is visible. The index has converged once a query
    # asking for every document returns every ingested document, with the same ranking twice.
    prev_order, prev_results = None, None
    settled = False
    deadline = time.monotonic() + 180.0
    while time.monotonic() < deadline:
        results = _retrieve()
        order = [_key(r) for r in results]
        if _uris(results) == corpus_uris and order == prev_order:
            settled = True
            break
        prev_order, prev_results = order, results
        time.sleep(5)
    assert settled, (
        "knowledge base retrieval never returned every ingested document in the same order on "
        f"consecutive identical-input calls within 180s of ingestion COMPLETE (last: {prev_order})"
    )
    first = prev_results

    # The graded comparison: one more call, past the settling point, must still agree exactly.
    second = _retrieve()

    assert len(first) == len(second), (
        f"retrieval result count changed between identical calls: {len(first)} != {len(second)}"
    )

    first_order = [_key(r) for r in first]
    second_order = [_key(r) for r in second]
    assert first_order == second_order, (
        f"retrieval ranking order changed between identical calls: {first_order} != {second_order}"
    )

    # Scores are float32 similarities serialized as doubles, so identical calls agree to a few
    # float32 ulps rather than bit for bit; a re-ranking or per-call randomness moves them far more.
    first_scores = [r.get("score") for r in first]
    second_scores = [r.get("score") for r in second]
    assert all(isinstance(score, float) for score in first_scores + second_scores), (
        f"every retrieval result must carry a numeric relevance score: {first_scores}, {second_scores}"
    )
    assert all(
        math.isclose(a, b, rel_tol=_SCORE_REL_TOL) for a, b in zip(first_scores, second_scores)
    ), f"retrieval relevance scores changed between identical calls: {first_scores} != {second_scores}"

    # The ranking is real semantic relevance, not a no-op: over the whole corpus the top-ranked
    # chunk comes from one of the refund-policy documents, not from an unrelated one.
    top_uri = first[0].get("location", {}).get("s3Location", {}).get("uri", "")
    assert "refund-policy" in top_uri, (
        f"top-ranked retrieval result was not relevant to the refund-policy query: {top_uri!r}"
    )


# ===== helpers =====

def _create_data_bucket(ctx):
    s3 = ctx.client("s3")
    bucket_name = ctx.unique_name("sim2real-kb-bucket-").lower()
    # "us-east-1" here is not a region pin on the check (ctx.region drives every client) -- it is
    # the S3 CreateBucket quirk where that one region rejects an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket_name)
    else:
        s3.create_bucket(
            Bucket=bucket_name,
            CreateBucketConfiguration={"LocationConstraint": ctx.region},
        )
    ctx.on_cleanup(lambda: _delete_bucket(ctx, bucket_name))
    s3.put_bucket_tagging(
        Bucket=bucket_name, Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"}]}
    )
    for key, body in _DOCS.items():
        s3.put_object(Bucket=bucket_name, Key=key, Body=body.encode(), ContentType="text/plain")
    return bucket_name, f"arn:aws:s3:::{bucket_name}"


def _delete_bucket(ctx, bucket_name: str) -> None:
    s3 = ctx.client("s3")
    try:
        objects = s3.list_objects_v2(Bucket=bucket_name).get("Contents", [])
        for obj in objects:
            s3.delete_object(Bucket=bucket_name, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket_name)
    except ClientError as err:
        if not _gone(err):
            raise


def _create_opensearch_collection(ctx, kb_role_arn: str, caller_arn: str):
    aoss = ctx.client("opensearchserverless")
    name = ctx.unique_name("sim2real-coll-")[:32].lower().rstrip("-") or "sim2real-coll"

    enc_policy_name = f"{name}-enc"[:32]
    aoss.create_security_policy(
        name=enc_policy_name,
        type="encryption",
        policy=json.dumps(
            {"Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}], "AWSOwnedKey": True}
        ),
    )
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, enc_policy_name, "encryption"))

    # The VPC endpoint admits the in-VPC runner; Bedrock reaches the collection as a source service.
    vpce_id = _private_vpc_endpoint(ctx)

    net_policy_name = f"{name}-net"[:32]
    aoss.create_security_policy(
        name=net_policy_name,
        type="network",
        policy=json.dumps(
            [
                {
                    "Rules": [
                        {"ResourceType": "collection", "Resource": [f"collection/{name}"]},
                        {"ResourceType": "dashboard", "Resource": [f"collection/{name}"]},
                    ],
                    "AllowFromPublic": False,
                    "SourceVPCEs": [vpce_id],
                    "SourceServices": ["bedrock.amazonaws.com"],
                }
            ]
        ),
    )
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, net_policy_name, "network"))
    _create_data_access_policy(ctx, name, kb_role_arn, caller_arn)

    created = aoss.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real:managed", "value": "true"}]
    )["createCollectionDetail"]
    collection_id = created["id"]
    collection_arn = created["arn"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, collection_id))

    deadline = time.monotonic() + _COLLECTION_ACTIVE_TIMEOUT_S
    endpoint = None
    status = None
    while time.monotonic() < deadline:
        details = aoss.batch_get_collection(ids=[collection_id])["collectionDetails"]
        if details:
            status = details[0]["status"]
            if status == "ACTIVE":
                endpoint = details[0]["collectionEndpoint"]
                break
            if status == "FAILED":
                raise AssertionError(f"opensearch serverless collection {name} FAILED")
        time.sleep(2)
    if endpoint is None:
        raise AssertionError(f"opensearch serverless collection {name} never became ACTIVE (last={status})")
    return name, collection_arn, endpoint


def _delete_security_policy(ctx, name: str, policy_type: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_security_policy(name=name, type=policy_type)
    except ClientError as err:
        if not _gone(err):
            raise


def _delete_collection(ctx, collection_id: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_collection(id=collection_id)
    except ClientError as err:
        if not _gone(err):
            raise


def _create_data_access_policy(ctx, collection_name: str, kb_role_arn: str, caller_arn: str) -> None:
    aoss = ctx.client("opensearchserverless")
    policy_name = f"{collection_name}-acc"[:32]
    aoss.create_access_policy(
        name=policy_name,
        type="data",
        policy=json.dumps(
            [
                {
                    "Rules": [
                        {
                            "ResourceType": "index",
                            "Resource": [f"index/{collection_name}/*"],
                            "Permission": ["aoss:*"],
                        },
                        {
                            "ResourceType": "collection",
                            "Resource": [f"collection/{collection_name}"],
                            "Permission": ["aoss:*"],
                        },
                    ],
                    "Principal": [kb_role_arn, caller_arn],
                }
            ]
        ),
    )
    ctx.on_cleanup(lambda: _delete_access_policy(ctx, policy_name))
    # No read tells us the data access policy has propagated; _create_index_when_authorized
    # retries the dependent call's 403 within _ACCESS_POLICY_PROPAGATION_S instead.


def _delete_access_policy(ctx, policy_name: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_access_policy(name=policy_name, type="data")
    except ClientError as err:
        if not _gone(err):
            raise


def _create_kb_role(ctx, role_name: str) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    return role_arn


def _put_kb_role_policy(ctx, region: str, collection_arn: str, bucket_arn: str, role_name: str) -> None:
    iam = ctx.client("iam")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": collection_arn},
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{region}::foundation-model/{_EMBED_MODEL_ID}",
            },
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": [bucket_arn, f"{bucket_arn}/*"]},
        ],
    }
    policy_name = "sim2real-kbpolicy"
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _delete_inline_policy(ctx, role_name, policy_name))
    iam.tag_role(RoleName=role_name, Tags=[{"Key": "sim2real:managed", "Value": "true"}])


def _delete_role(ctx, role_name: str) -> None:
    try:
        ctx.client("iam").delete_role(RoleName=role_name)
    except ClientError as err:
        if not _gone(err):
            raise


def _delete_inline_policy(ctx, role_name: str, policy_name: str) -> None:
    try:
        ctx.client("iam").delete_role_policy(RoleName=role_name, PolicyName=policy_name)
    except ClientError as err:
        if not _gone(err):
            raise


def _create_knowledge_base_with_retry(
    bedrock_agent, *, name: str, role_arn: str, embedding_model_arn: str, collection_arn: str, timeout_s: float = 60.0
) -> str:
    """CreateKnowledgeBase validates that ``role_arn`` is assumable and its inline policy grants
    the collection/model access it just declared; IAM trust and policy propagation lags behind the
    write that created them by up to tens of seconds. Retrying the real dependent call on the
    specific transient error is the bounded wait -- there is no separate read that would tell us
    "propagated" any sooner."""
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return bedrock_agent.create_knowledge_base(
                name=name,
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn": embedding_model_arn,
                        "embeddingModelConfiguration": {
                            "bedrockEmbeddingModelConfiguration": {"dimensions": _EMBED_DIM}
                        },
                    },
                },
                storageConfiguration={
                    "type": "OPENSEARCH_SERVERLESS",
                    "opensearchServerlessConfiguration": {
                        "collectionArn": collection_arn,
                        "vectorIndexName": _INDEX_NAME,
                        "fieldMapping": {
                            "vectorField": _VECTOR_FIELD,
                            "textField": _TEXT_FIELD,
                            "metadataField": _METADATA_FIELD,
                        },
                    },
                },
                tags={"sim2real:managed": "true"},
            )["knowledgeBase"]["knowledgeBaseId"]
        except ClientError as err:
            if err.response.get("Error", {}).get("Code") != "ValidationException":
                raise
            last_err = err
            time.sleep(5)
    raise AssertionError(f"CreateKnowledgeBase never succeeded past role propagation: {last_err}")


def _create_vector_index(aoss_client) -> None:
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                _VECTOR_FIELD: {
                    "type": "knn_vector",
                    "dimension": _EMBED_DIM,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                _TEXT_FIELD: {"type": "text"},
                _METADATA_FIELD: {"type": "text"},
            }
        },
    }
    _create_index_when_authorized(aoss_client, _INDEX_NAME, body)


def _wait_kb_status(ctx, kb_id: str, ok_statuses: set[str], timeout_s: float = 180.0) -> None:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        status = bedrock_agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"]
        if status in ok_statuses:
            return
        if status == "FAILED":
            raise AssertionError(f"knowledge base {kb_id} entered FAILED status")
        time.sleep(5)
    raise AssertionError(f"knowledge base {kb_id} never reached {ok_statuses}, last status={status}")


def _start_ingestion_job_with_retry(bedrock_agent, kb_id: str, data_source_id: str, timeout_s: float = 120.0) -> str:
    """StartIngestionJob validates the OpenSearch Serverless index directly (not through
    GetKnowledgeBase, which already reports ACTIVE by this point) -- measured on real AWS, the
    index create in `_create_vector_index` returning success does not mean this control-plane
    call can see it yet ("no such index" ValidationException). Retry the real dependent call on
    that specific error instead of guessing how long index visibility lags."""
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return bedrock_agent.start_ingestion_job(
                knowledgeBaseId=kb_id, dataSourceId=data_source_id
            )["ingestionJob"]["ingestionJobId"]
        except ClientError as err:
            error = err.response.get("Error", {})
            if error.get("Code") != "ValidationException" or "no such index" not in error.get("Message", "").lower():
                raise
            last_err = err
            time.sleep(5)
    raise AssertionError(f"StartIngestionJob never saw the vector index become visible: {last_err}")


def _wait_ingestion_complete(
    bedrock_agent, kb_id: str, data_source_id: str, ingestion_job_id: str, timeout_s: float = 180.0
) -> dict:
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        job = bedrock_agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=data_source_id, ingestionJobId=ingestion_job_id
        )["ingestionJob"]
        status = job["status"]
        if status == "COMPLETE":
            return job
        if status == "FAILED":
            raise AssertionError(f"ingestion job {ingestion_job_id} FAILED")
        time.sleep(5)
    raise AssertionError(f"ingestion job {ingestion_job_id} never reached COMPLETE, last status={status}")


def _wait_resolvable(host, port):
    """Poll name resolution of the collection endpoint until it resolves."""
    import socket

    deadline = time.monotonic() + _ENDPOINT_RESOLVE_TIMEOUT_S
    while True:
        try:
            socket.getaddrinfo(host, port)
            return
        except socket.gaierror as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"collection endpoint {host} did not resolve within {_ENDPOINT_RESOLVE_TIMEOUT_S}s: {exc}"
                ) from exc
        time.sleep(2)


def _create_index_when_authorized(client, index_name, body):
    """Create the index, retrying only the 403 or 401 a just-created data access or network policy
    returns while it propagates, then poll HEAD /<index> until the acknowledged index is visible."""
    from opensearchpy.exceptions import AuthenticationException, AuthorizationException

    not_yet_enforced = (AuthenticationException, AuthorizationException)
    authorized_by = time.monotonic() + _ACCESS_POLICY_PROPAGATION_S
    while True:
        try:
            client.indices.create(index=index_name, body=body)
            break
        except not_yet_enforced:
            if time.monotonic() >= authorized_by:
                raise
        time.sleep(2)
    # Enforcement reaches the collection's readers unevenly, so a reader can still answer 403 or
    # 401 after the create was authorized; that is retried until the later of the propagation
    # deadline and the visibility deadline.
    visible_by = time.monotonic() + _INDEX_VISIBLE_TIMEOUT_S
    while True:
        try:
            visible = client.indices.exists(index=index_name)
        except not_yet_enforced:
            if time.monotonic() >= max(authorized_by, visible_by):
                raise
        else:
            if visible:
                return
            if time.monotonic() >= visible_by:
                raise AssertionError(f"index {index_name} was not visible within {_INDEX_VISIBLE_TIMEOUT_S}s of its create")
        time.sleep(5.0)


#: Error codes meaning the resource a teardown deletes is already gone.
_GONE_CODES = frozenset({"ResourceNotFoundException", "NoSuchBucket", "NoSuchEntity"})


def _gone(err: ClientError) -> bool:
    """True when a teardown's delete failed only because the resource is already gone."""
    return err.response.get("Error", {}).get("Code") in _GONE_CODES


#: A data source's delete and a knowledge base's delete both finish asynchronously (DELETING).
#: Under a data source's DELETE data deletion policy, the default, Bedrock removes the data
#: source's vectors from the collection as the KB role before the data source is gone, so the
#: collection, its policies and the role's access must outlive both deletes.
_KB_DELETE_TIMEOUT_S = 300.0


def _teardown_knowledge_base(bedrock, kb_id):
    """Delete each of the KB's data sources and wait until GetDataSource is not-found, then the KB
    and wait until GetKnowledgeBase is not-found. It is registered after the collection, its
    policies and the KB role, so it runs before their teardowns."""
    from botocore.exceptions import ClientError

    try:
        ds_ids = [
            summary["dataSourceId"]
            for page in bedrock.get_paginator("list_data_sources").paginate(knowledgeBaseId=kb_id)
            for summary in page["dataSourceSummaries"]
        ]
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        ds_ids = []
    for ds_id in ds_ids:
        _delete_until_gone(
            f"data source {ds_id}",
            lambda ds_id=ds_id: bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"],
            lambda ds_id=ds_id: bedrock.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        )
    _delete_until_gone(
        f"knowledge base {kb_id}",
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id),
    )


def _delete_until_gone(what, get, delete, timeout_s=_KB_DELETE_TIMEOUT_S, interval_s=5.0):
    """Delete the resource unless it is already DELETING, then poll ``get`` until it is not-found.
    DELETE_UNSUCCESSFUL raises with the resource's failureReasons, as does any other error."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    deleted = False
    while True:
        try:
            resource = get()
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        status = resource.get("status")
        if status == "DELETE_UNSUCCESSFUL":
            raise RuntimeError(f"{what} is DELETE_UNSUCCESSFUL: {resource.get('failureReasons')}")
        if not deleted and status != "DELETING":
            try:
                delete()
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
            continue
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{what} is still {status} {timeout_s}s after its delete")
        time.sleep(interval_s)


#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0
#: The suite's cleanup budget, shared by the VPC endpoint's and its security group's teardowns.
_VPCE_CLEANUP_S = 900.0


def _private_vpc_endpoint(ctx) -> str:
    """An OpenSearch Serverless VPC endpoint in the run's private subnets whose security group
    admits only the in-VPC runner on 443; the collection's network policy admits only it."""
    aoss = ctx.client("opensearchserverless")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    cleanup_by: list[float] = []

    def deadline() -> float:
        if not cleanup_by:
            cleanup_by.append(time.monotonic() + _VPCE_CLEANUP_S)
        return cleanup_by[0]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearch serverless vpc endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound", "DependencyViolation", deadline()
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    vpce_id = aoss.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-aoss-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids[:2],
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _delete_vpc_endpoint() -> None:
        by = deadline()
        _delete_retrying(
            lambda: aoss.delete_vpc_endpoint(id=vpce_id), "ResourceNotFoundException", "ConflictException", by
        )
        while True:
            if not aoss.batch_get_vpc_endpoint(ids=[vpce_id])["vpcEndpointDetails"]:
                return
            if time.monotonic() >= by:
                raise RuntimeError(f"VPC endpoint {vpce_id} still exists at the cleanup deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_vpc_endpoint)
    left = ctx.time_left()
    active_by = time.monotonic() + (_VPCE_ACTIVE_TIMEOUT_S if left is None else min(_VPCE_ACTIVE_TIMEOUT_S, left))
    while True:
        details = aoss.batch_get_vpc_endpoint(ids=[vpce_id])["vpcEndpointDetails"]
        status = details[0]["status"] if details else None
        if status == "ACTIVE":
            return vpce_id
        if status == "FAILED" or time.monotonic() >= active_by:
            raise AssertionError(f"VPC endpoint {vpce_id} is {status}, not ACTIVE")
        time.sleep(2)


def _delete_retrying(delete, gone_code, busy_code, deadline) -> None:
    """Run a teardown's delete: return on gone_code, retry busy_code every 2 s to the deadline,
    raise everything else."""
    from botocore.exceptions import ClientError

    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == gone_code:
                return
            if code != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
