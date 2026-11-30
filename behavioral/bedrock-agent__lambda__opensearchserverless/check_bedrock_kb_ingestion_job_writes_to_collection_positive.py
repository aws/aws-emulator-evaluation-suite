"""bedrock-kb-ingestion-job-writes-to-collection-positive."""

from __future__ import annotations

import hashlib
import json
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

import botocore.credentials
import botocore.exceptions
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

from behavioral_harness import tags

CHECK = "bedrock-kb-ingestion-job-writes-to-collection-positive"
GROUP = "event-propagation"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

VECTOR_FIELD = "vector_field"
TEXT_FIELD = "text_field"
METADATA_FIELD = "metadata_field"
EMBED_DIMS = 1536
SOURCE_SNIPPET = "sim2real-fidelity-marker-quokka-piano"

#: OpenSearch Serverless collection creation typically takes several minutes; BatchGetCollection
#: reports CREATING until ACTIVE, and the bound covers the slowest creations seen on real AWS.
_COLLECTION_ACTIVE_TIMEOUT_S = 900.0
#: A new data access or network policy takes up to a few minutes to be enforced, so a data-plane
#: 403 (data access) or 401 (network) inside this window is propagation, and after it a denial.
_ACCESS_POLICY_PROPAGATION_S = 300.0
#: A new collection's endpoint name can take minutes to resolve after the collection is ACTIVE.
_ENDPOINT_RESOLVE_TIMEOUT_S = 300.0
#: An acknowledged index create becomes readable after a short lag.
_INDEX_VISIBLE_TIMEOUT_S = 120.0
#: A collection serves searches from compute separate from indexing, so an indexed document
#: becomes searchable after a lag that exceeds a minute on real AWS.
_SEARCHABLE_TIMEOUT_S = 180.0


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "dp:endpoint",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """StartIngestionJob on a knowledge base actually writes documents into the target
    OpenSearch Serverless collection: verified by querying the collection's data
    plane directly (not just checking the ingestion job's reported status)."""
    coll_name = _aoss_name(ctx, "sim2real-evp")
    role_name = ctx.unique_name("sim2real-kb-role-")
    cleanup_by: list[float] = []
    role_arn = _create_kb_role(ctx, role_name, cleanup_by)
    _create_encryption_policy(ctx, coll_name, cleanup_by)
    vpce_id = _create_private_vpc_endpoint(ctx, cleanup_by=cleanup_by)
    _create_network_policy(ctx, coll_name, vpce_id, cleanup_by)
    indexer_arn = _create_indexer_role(ctx, ctx.unique_name("sim2real-kb-idx-"), cleanup_by)
    _create_data_access_policy(ctx, coll_name, [role_arn, indexer_arn], cleanup_by)

    coll = _create_vectorsearch_collection(ctx, coll_name, cleanup_by)
    detail = _wait_collection_active(ctx, coll["id"])
    _wait_vpc_endpoint_active(ctx, vpce_id)
    collection_arn = detail["arn"]
    endpoint = detail["collectionEndpoint"]

    index_name = _aoss_name(ctx, "sim2real-evix")
    search_client = _make_search_client(ctx, endpoint, _assume_role_credentials(ctx, indexer_arn))
    _create_vector_index(search_client, index_name)
    _wait_index_visible(search_client, index_name)

    kb_name = ctx.unique_name("sim2real-kb-")
    kb = _create_knowledge_base(ctx, kb_name, role_arn, collection_arn, index_name)
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda: _teardown_knowledge_base(ctx.client("bedrock-agent"), kb_id))
    _wait_kb_status(ctx, kb_id, {"ACTIVE", "FAILED"})

    bucket, key, body = _create_s3_source_bucket(ctx)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    ds = _create_s3_data_source(ctx, kb_id, bucket_arn, ctx.unique_name("sim2real-ds-"))
    ds_id = ds["dataSourceId"]

    job = _start_ingestion_and_wait(ctx, kb_id, ds_id)
    assert job["status"] == "COMPLETE", f"ingestion job did not complete: {job}"
    stats = job.get("statistics", {})
    assert stats.get("numberOfNewDocumentsIndexed") == 1 and stats.get("numberOfDocumentsFailed") == 0, (
        f"ingestion did not index the one source document: {stats}"
    )

    # Ground truth: query the collection's data plane directly rather than trusting
    # the ingestion job's self-reported status.
    hits = _poll_until(
        lambda: search_client.search(
            index=index_name, body={"query": {"match": {TEXT_FIELD: "quokka"}}}
        ),
        lambda resp: resp["hits"]["total"]["value"] >= 1,
        timeout_s=_SEARCHABLE_TIMEOUT_S,
        interval_s=5,
    )
    assert hits["hits"]["total"]["value"] >= 1, (
        "no documents were found in the collection after ingestion"
    )
    assert (
        SOURCE_SNIPPET.split("-")[-1] in hits["hits"]["hits"][0]["_source"][TEXT_FIELD]
    ), "indexed text field does not contain the source document content"


def _wait_index_visible(search_client, index_name: str, timeout_s: float = _INDEX_VISIBLE_TIMEOUT_S) -> None:
    """Block until the just-created index is readable, not merely accepted: AOSS acknowledges
    indices.create before the index answers HEAD /<index> and a search, and Bedrock rejects an
    index it cannot read yet ("no such index")."""
    deadline = time.monotonic() + timeout_s
    probe = {"size": 0, "query": {"match_all": {}}}
    while True:
        if search_client.indices.exists(index=index_name):
            status, _ = search_client.raw("POST", f"/{index_name}/_search", probe)
            if status == 200:
                return
        if time.monotonic() >= deadline:
            raise AssertionError(f"index {index_name!r} was not readable within {timeout_s}s of its create")
        time.sleep(5)


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"condition never became true within {timeout_s}s; last observed: {last}"
    )


def _aoss_name(ctx: Any, prefix: str) -> str:
    raw = ctx.unique_name(prefix).lower()
    raw = "".join(c if (c.isalnum() or c == "-") else "-" for c in raw)
    return raw[:32].rstrip("-")


def _create_indexer_role(ctx: Any, name: str, cleanup_by: list[float]) -> str:
    """A role this check owns for its own data-plane calls (index create, search), so the data
    access policy grants only principals the check created."""
    iam = ctx.client("iam")
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name, cleanup_by))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="sim2real-inline",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"}
                ],
            }
        ),
    )
    return role["Arn"]


def _assume_role_credentials(ctx: Any, role_arn: str, timeout_s: float = 120.0):
    """Assume the check's indexer role, waiting out IAM propagation of the new trust policy."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName=ctx.unique_name("sim2real-idx-")[:64]
            )["Credentials"]
            return botocore.credentials.Credentials(
                creds["AccessKeyId"], creds["SecretAccessKey"], creds["SessionToken"]
            )
        except botocore.exceptions.ClientError as exc:
            last_exc = exc
            time.sleep(2)
    raise AssertionError(f"could not assume {role_arn} within {timeout_s}s: {last_exc}")


def _create_kb_role(ctx: Any, name: str, cleanup_by: list[float]) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name, cleanup_by))
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=name,
        PolicyName="sim2real-inline",
        PolicyDocument=json.dumps(policy_doc),
    )
    return role["Arn"]


def _delete_role(ctx: Any, name: str, cleanup_by: list[float]) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
    except botocore.exceptions.ClientError as err:
        if err.response.get("Error", {}).get("Code") not in _GONE_CODES:
            raise
    _delete_retrying(cleanup_by, lambda: iam.delete_role(RoleName=name))


def _create_encryption_policy(ctx: Any, coll_name: str, cleanup_by: list[float]) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-enc")
    policy = json.dumps(
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}
            ],
            "AWSOwnedKey": True,
        }
    )
    client.create_security_policy(name=name, type="encryption", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "encryption", cleanup_by))


def _create_network_policy(
    ctx: Any, coll_name: str, vpce_id: str, cleanup_by: list[float]
) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-net")
    policy = json.dumps(
        [
            {
                "Description": "private access through the check's VPC endpoint and for Bedrock",
                "Rules": [
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{coll_name}"],
                    },
                ],
                "AllowFromPublic": False,
                "SourceVPCEs": [vpce_id],
                "SourceServices": ["bedrock.amazonaws.com"],
            }
        ]
    )
    client.create_security_policy(name=name, type="network", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "network", cleanup_by))


def _delete_security_policy(ctx: Any, name: str, type_: str, cleanup_by: list[float]) -> None:
    client = ctx.client("opensearchserverless")
    _delete_retrying(cleanup_by, lambda: client.delete_security_policy(name=name, type=type_))


def _create_data_access_policy(
    ctx: Any, coll_name: str, principal_arns: list[str], cleanup_by: list[float]
) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-dap")
    policy = json.dumps(
        [
            {
                "Rules": [
                    {
                        "ResourceType": "index",
                        "Resource": [f"index/{coll_name}/*"],
                        "Permission": [
                            "aoss:CreateIndex",
                            "aoss:DescribeIndex",
                            "aoss:UpdateIndex",
                            "aoss:DeleteIndex",
                            "aoss:ReadDocument",
                            "aoss:WriteDocument",
                        ],
                    },
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{coll_name}"],
                        "Permission": [
                            "aoss:CreateCollectionItems",
                            "aoss:DescribeCollectionItems",
                            "aoss:UpdateCollectionItems",
                        ],
                    },
                ],
                "Principal": principal_arns,
            }
        ]
    )
    client.create_access_policy(name=name, type="data", policy=policy)
    ctx.on_cleanup(lambda: _delete_access_policy(ctx, name, cleanup_by))


def _delete_access_policy(ctx: Any, name: str, cleanup_by: list[float]) -> None:
    client = ctx.client("opensearchserverless")
    _delete_retrying(cleanup_by, lambda: client.delete_access_policy(name=name, type="data"))


def _create_vectorsearch_collection(
    ctx: Any, name: str, cleanup_by: list[float]
) -> dict[str, str]:
    client = ctx.client("opensearchserverless")
    resp = client.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )
    coll_id = resp["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, coll_id, cleanup_by))
    return {"id": coll_id}


def _delete_collection(ctx: Any, coll_id: str, cleanup_by: list[float]) -> None:
    client = ctx.client("opensearchserverless")
    _delete_retrying(cleanup_by, lambda: client.delete_collection(id=coll_id))


def _wait_collection_active(
    ctx: Any, coll_id: str, timeout_s: float = _COLLECTION_ACTIVE_TIMEOUT_S
) -> dict[str, Any]:
    client = ctx.client("opensearchserverless")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        detail = client.batch_get_collection(ids=[coll_id])["collectionDetails"][0]
        if detail["status"] == "ACTIVE":
            return detail
        if detail["status"] == "FAILED":
            raise AssertionError(f"collection creation failed: {detail}")
        time.sleep(2)
    raise AssertionError("collection never became ACTIVE within timeout")


class _AossIndices:
    def __init__(self, client: "_AossClient") -> None:
        self._client = client

    def create(self, *, index: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._client.request("PUT", f"/{index}", body)

    def exists(self, *, index: str) -> bool:
        status, _ = self._client.raw("HEAD", f"/{index}")
        return status == 200


class _AossClient:
    """SigV4-signed (service `aoss`) JSON calls against one collection endpoint."""

    def __init__(
        self,
        region: str,
        endpoint: str,
        credentials: Any,
        timeout: int,
        route_headers: dict[str, str],
        tls: ssl.SSLContext,
    ) -> None:
        self._region = region
        self._base = endpoint.rstrip("/")
        self._credentials = credentials
        self._timeout = timeout
        self._route_headers = route_headers
        self._tls = tls
        self.indices = _AossIndices(self)

    def raw(self, method: str, path: str, body: dict[str, Any] | None = None):
        data = json.dumps(body).encode() if body is not None else b""
        headers = {"x-amz-content-sha256": hashlib.sha256(data).hexdigest()}
        if body is not None:
            headers["Content-Type"] = "application/json"
        headers.update(self._route_headers)  # signed, so the signature covers the collection's host
        url = f"{self._base}{path}"
        signed = AWSRequest(method=method, url=url, data=data, headers=headers)
        SigV4Auth(self._credentials, "aoss", self._region).add_auth(signed)
        req = urllib.request.Request(
            url, data=data or None, headers=dict(signed.headers.items()), method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._tls) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def request(self, method: str, path: str, body: dict[str, Any] | None = None):
        status, text = self.raw(method, path, body)
        if status not in (200, 201):
            raise AssertionError(f"{method} {path} -> {status}: {text}")
        return json.loads(text or "{}")

    def search(self, *, index: str, body: dict[str, Any]) -> dict[str, Any]:
        return self.request("POST", f"/{index}/_search", body)


def _make_search_client(ctx: Any, endpoint: str, credentials: Any, timeout: int = 30):
    # The collection endpoint at the target's URL; the route headers name the collection when the
    # target serves it at its own endpoint.
    url, route_headers = ctx.endpoint_route(endpoint)
    route = urlsplit(url)
    _wait_resolvable(route.hostname, route.port or (443 if route.scheme == "https" else 80))
    verify = ctx.http_verify
    if verify is False:
        tls = ssl._create_unverified_context()
    else:
        tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    return _AossClient(ctx.region, url, credentials, timeout, route_headers, tls)


def _create_vector_index(
    search_client: Any, index_name: str, dims: int = EMBED_DIMS
) -> None:
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                VECTOR_FIELD: {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                TEXT_FIELD: {"type": "text"},
                METADATA_FIELD: {"type": "text"},
            }
        },
    }
    # Retry only the 403 or 401 a just-created data access or network policy returns while it
    # propagates, or the dropped connection the endpoint answers until the network policy
    # reaches its VPC endpoint.
    deadline = time.monotonic() + _ACCESS_POLICY_PROPAGATION_S
    while True:
        try:
            status, text = search_client.raw("PUT", f"/{index_name}", body)
        except ConnectionResetError as exc:
            status, text = 0, type(exc).__name__
        if status in (200, 201):
            return
        if status not in (0, 401, 403) or time.monotonic() >= deadline:
            raise AssertionError(f"PUT /{index_name} -> {status}: {text}")
        time.sleep(2)


def _wait_resolvable(host: str, port: int) -> None:
    """Poll name resolution of the collection endpoint until it resolves."""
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


def _create_knowledge_base(
    ctx: Any,
    name: str,
    role_arn: str,
    collection_arn: str,
    index_name: str,
    timeout_s: float = _ACCESS_POLICY_PROPAGATION_S,
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    field_mapping = {
        "vectorField": VECTOR_FIELD,
        "textField": TEXT_FIELD,
        "metadataField": METADATA_FIELD,
    }
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = bedrock_agent.create_knowledge_base(
                name=name,
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1"
                    },
                },
                storageConfiguration={
                    "type": "OPENSEARCH_SERVERLESS",
                    "opensearchServerlessConfiguration": {
                        "collectionArn": collection_arn,
                        "vectorIndexName": index_name,
                        "fieldMapping": field_mapping,
                    },
                },
                tags={"sim2real": CHECK},
            )
            return resp["knowledgeBase"]
        except botocore.exceptions.ClientError as exc:
            last_err = exc
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            # IAM role propagation, or Bedrock's own reader not yet seeing the new index or policies.
            if code == "ValidationException" and ("assume" in msg or "role" in msg or _storage_not_ready(msg)):
                time.sleep(2)
                continue
            raise
    raise last_err  # type: ignore[misc]


def _wait_kb_status(
    ctx: Any, kb_id: str, target_statuses: set[str], timeout_s: float = 180.0
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        kb = bedrock_agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
        if kb["status"] in target_statuses:
            return kb
        time.sleep(5)
    raise AssertionError(f"knowledge base never reached {target_statuses}")


def _create_s3_source_bucket(ctx: Any, key: str = "doc.txt") -> tuple[str, str, str]:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kb-src-")
    body = (
        f"This test document embeds a unique marker for verification: {SOURCE_SNIPPET}."
    )
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    return bucket, key, body


def _empty_and_delete_bucket(ctx: Any, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except botocore.exceptions.ClientError as err:
        if err.response.get("Error", {}).get("Code") not in _GONE_CODES:
            raise


def _create_s3_data_source(
    ctx: Any, kb_id: str, bucket_arn: str, name: str
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    resp = bedrock_agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=name,
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": bucket_arn},
        },
    )
    return resp["dataSource"]


def _start_ingestion_and_wait(
    ctx: Any, kb_id: str, ds_id: str, timeout_s: float = 600.0
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    job = _start_ingestion_job(bedrock_agent, kb_id, ds_id)[
        "ingestionJob"
    ]
    job_id = job["ingestionJobId"]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        job = bedrock_agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"]
        if job["status"] in ("COMPLETE", "FAILED"):
            return job
        time.sleep(2)
    raise AssertionError("ingestion job never reached a terminal state")


def _start_ingestion_job(bedrock, kb_id, ds_id):
    """StartIngestionJob, retrying only the refusal Bedrock returns while its own reader cannot see
    the just-created vector index yet ("no such index"); a refused call starts no job."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _INDEX_VISIBLE_TIMEOUT_S
    while True:
        try:
            return bedrock.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)
        except ClientError as exc:
            error = exc.response["Error"]
            message = error.get("Message", "").lower()
            index_not_visible = error["Code"] == "ValidationException" and "no such index" in message
            if not index_not_visible or time.monotonic() >= deadline:
                raise
        time.sleep(2.0)


#: Error codes meaning the resource a teardown deletes is already gone.
_GONE_CODES = frozenset(
    {"ResourceNotFoundException", "NoSuchBucket", "NoSuchEntity", "InvalidGroup.NotFound"}
)
#: A teardown delete refused while the resource is still in use or settling.
_BUSY_CODES = frozenset({"ConflictException", "DeleteConflict", "DependencyViolation"})


#: The suite's cleanup budget; the retries of every teardown of one run share one deadline in it.
_CLEANUP_BUDGET_S = 900.0


def _cleanup_deadline(cleanup_by: list[float]) -> float:
    """The run's one teardown deadline, started by the first teardown that asks for it."""
    if not cleanup_by:
        cleanup_by.append(time.monotonic() + _CLEANUP_BUDGET_S)
    return cleanup_by[0]


def _delete_retrying(cleanup_by: list[float], delete) -> None:
    """Run a teardown's delete: already gone is done; a still-in-use refusal (ConflictException,
    IAM DeleteConflict, EC2 DependencyViolation) retries every 2 s to the run's cleanup deadline;
    the rest raise."""
    deadline = _cleanup_deadline(cleanup_by)
    while True:
        try:
            delete()
            return
        except botocore.exceptions.ClientError as err:
            code = err.response.get("Error", {}).get("Code")
            if code in _GONE_CODES:
                return
            if code not in _BUSY_CODES or time.monotonic() >= deadline:
                raise
        time.sleep(2)

def _storage_not_ready(message: str) -> bool:
    """Bedrock's refusal while its reader cannot use the collection yet: the OpenSearch 401
    (network policy), 403 (data access policy) or "no such index" it wraps in the "storage
    configuration provided is invalid" error while a just-created policy or index propagates."""
    m = message.lower()
    return "storage configuration provided is invalid" in m and any(
        s in m for s in ("401", "403", "security_exception", "no such index")
    )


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


#: OpenSearch Serverless VPC endpoints usually turn ACTIVE within a few minutes of their create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0


def _create_private_vpc_endpoint(ctx, cleanup_by: list[float]) -> str:
    """An OpenSearch Serverless VPC endpoint in the run network's private subnets; its group admits
    tcp/443 only from the in-VPC runner. Teardowns delete both."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    aoss = ctx.client("opensearchserverless")

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real OpenSearch Serverless VPC endpoint",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "true"}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        cleanup_by, lambda: ec2.delete_security_group(GroupId=sg_id)))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(443)],
    )
    vpce_id = aoss.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-vpce-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids,
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def delete_vpce() -> None:
        _delete_retrying(cleanup_by, lambda: aoss.delete_vpc_endpoint(id=vpce_id))
        while details := aoss.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails"):
            if time.monotonic() >= _cleanup_deadline(cleanup_by):
                raise RuntimeError(f"VPC endpoint {vpce_id} still exists after its delete: {details}")
            time.sleep(2)

    ctx.on_cleanup(delete_vpce)
    return vpce_id


def _wait_vpc_endpoint_active(ctx, vpce_id: str) -> None:
    """Poll BatchGetVpcEndpoint every 2 s until the endpoint is ACTIVE; FAILED raises."""
    aoss = ctx.client("opensearchserverless")
    left = ctx.time_left()
    deadline = time.monotonic() + (
        _VPCE_ACTIVE_TIMEOUT_S if left is None else max(1.0, min(_VPCE_ACTIVE_TIMEOUT_S, left - 5.0))
    )
    while True:
        details = aoss.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails", [])
        if details and details[0]["status"] == "ACTIVE":
            return
        if (details and details[0]["status"] == "FAILED") or time.monotonic() >= deadline:
            raise AssertionError(f"VPC endpoint {vpce_id} did not become ACTIVE: {details}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
