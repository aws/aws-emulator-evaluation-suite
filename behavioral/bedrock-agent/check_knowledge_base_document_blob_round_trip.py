"""knowledge-base-document-blob-round-trip."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from behavioral_harness import tags

CHECK = "knowledge-base-document-blob-round-trip"
GROUP = "server-side"
SERVICES = ["bedrock-agent"]

EMBEDDING_DIM = 1024
MARKER_TEXT = "S2R-MARKER-7f3a: caf\u00e9 m\u00fcnchen \u65e5\u672c\u8a9e emoji \U0001F389 blob-roundtrip"


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A raw-bytes document ingested via IngestKnowledgeBaseDocuments is tracked under its custom
    identifier, reaches INDEXED, and its multi-byte unicode text is retrieved byte-identical."""
    bedrock = ctx.client("bedrock-agent")
    kb = _create_vector_knowledge_base(ctx)
    kb_id = kb["id"]

    data_source = bedrock.create_data_source(
        knowledgeBaseId=kb_id,
        name=_slug(ctx, "sim2real-ds-custom-", max_len=40),
        dataSourceConfiguration={"type": "CUSTOM"},
    )["dataSource"]
    ds_id = data_source["dataSourceId"]
    ctx.on_cleanup(
        lambda: bedrock.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    )
    _poll_data_source_available(ctx, kb_id, ds_id)

    doc_id = "sim2real-blob-doc-1"
    payload = MARKER_TEXT.encode("utf-8")
    ingest = bedrock.ingest_knowledge_base_documents(
        knowledgeBaseId=kb_id,
        dataSourceId=ds_id,
        documents=[{
            "content": {
                "dataSourceType": "CUSTOM",
                "custom": {
                    "customDocumentIdentifier": {"id": doc_id},
                    "sourceType": "IN_LINE",
                    "inlineContent": {
                        "type": "BYTE",
                        "byteContent": {"mimeType": "text/plain", "data": payload},
                    },
                },
            }
        }],
    )
    ingested_id = ingest["documentDetails"][0]["identifier"]["custom"]["id"]
    assert ingested_id == doc_id, f"expected IngestKnowledgeBaseDocuments to echo custom id {doc_id!r}, got {ingested_id!r}"

    final_detail = _poll_document_status(ctx, kb_id, ds_id, doc_id)
    assert final_detail["status"] == "INDEXED", f"expected document {doc_id!r} to reach INDEXED, got {final_detail}"
    assert final_detail["identifier"]["dataSourceType"] == "CUSTOM", (
        f"expected identifier.dataSourceType == CUSTOM, got {final_detail['identifier']}"
    )
    assert final_detail["identifier"]["custom"]["id"] == doc_id, (
        f"expected GetKnowledgeBaseDocuments to track custom id {doc_id!r}, got {final_detail['identifier']}"
    )

    runtime = ctx.client("bedrock-agent-runtime")
    retrieved_text = _poll_for_marker_in_retrieval(ctx, runtime, kb_id, MARKER_TEXT)
    assert MARKER_TEXT in retrieved_text, (
        f"expected the byte-identical unicode marker {MARKER_TEXT!r} to be retrievable "
        f"via Retrieve, last combined result was {retrieved_text!r}"
    )


def _slug(ctx, prefix: str, max_len: int = 32) -> str:
    name = ctx.unique_name(prefix).lower()
    name = re.sub(r"[^a-z0-9-]", "-", name)
    name = re.sub(r"-+", "-", name).strip("-")
    return name[:max_len].rstrip("-")


def _retry_access_denied(fn, attempts: int = 10, delay: float = 6.0):
    from botocore.exceptions import ClientError

    last_error = None
    for _ in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ValidationException"):
                last_error = exc
                time.sleep(delay)
                continue
            raise
    raise last_error


def _create_kb_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-kb-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    resp = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust_policy),
        Tags=[{"Key": "sim2real", "Value": "knowledge-base-document-blob-round-trip"}],
    )
    role_arn = resp["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    inline_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="kb-access", PolicyDocument=json.dumps(inline_policy))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access"))
    # No fixed wait here: create_knowledge_base below is wrapped in
    # _retry_access_denied, which already absorbs this role/policy's IAM
    # propagation lag, and the AOSS collection provisioning in between takes
    # far longer than that lag on its own.
    return role_arn


def _create_aoss_collection(ctx, role_arn: str, caller_arn: str) -> dict:
    aoss = ctx.client("opensearchserverless")
    cname = _slug(ctx, "sim2real-kbv-", max_len=28)

    aoss.create_security_policy(
        name=f"{cname}-enc",
        type="encryption",
        policy=json.dumps({
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{cname}"]}],
            "AWSOwnedKey": True,
        }),
    )
    ctx.on_cleanup(lambda: aoss.delete_security_policy(name=f"{cname}-enc", type="encryption"))

    # The VPC endpoint admits the in-VPC runner; Bedrock reaches the collection as a source service.
    vpce_id = _private_vpc_endpoint(ctx)

    aoss.create_security_policy(
        name=f"{cname}-net",
        type="network",
        policy=json.dumps([{
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{cname}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
            "SourceServices": ["bedrock.amazonaws.com"],
        }]),
    )
    ctx.on_cleanup(lambda: aoss.delete_security_policy(name=f"{cname}-net", type="network"))

    aoss.create_access_policy(
        name=f"{cname}-data",
        type="data",
        policy=json.dumps([{
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{cname}"], "Permission": ["aoss:*"]},
                {"ResourceType": "index", "Resource": [f"index/{cname}/*"], "Permission": ["aoss:*"]},
            ],
            "Principal": [role_arn, caller_arn],
        }]),
    )
    ctx.on_cleanup(lambda: aoss.delete_access_policy(name=f"{cname}-data", type="data"))

    created = aoss.create_collection(
        name=cname,
        type="VECTORSEARCH",
        tags=[{"key": "sim2real", "value": "knowledge-base-document-blob-round-trip"}],
    )
    collection_id = created["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: aoss.delete_collection(id=collection_id))

    deadline = time.monotonic() + 600.0
    while time.monotonic() < deadline:
        details = aoss.batch_get_collection(ids=[collection_id])["collectionDetails"]
        if details and details[0]["status"] == "ACTIVE":
            return {
                "endpoint": details[0]["collectionEndpoint"].replace("https://", ""),
                "arn": details[0]["arn"],
                "name": cname,
            }
        if details and details[0]["status"] == "FAILED":
            raise AssertionError(f"AOSS collection {cname} FAILED: {details[0]}")
        time.sleep(2)
    raise AssertionError(f"AOSS collection {cname} never reached ACTIVE")


def _create_vector_index(ctx, endpoint: str, index_name: str, dimension: int) -> None:
    from opensearchpy import OpenSearch, RequestsHttpConnection
    from opensearchpy.helpers.signer import AWSV4SignerAuth
    from botocore.credentials import Credentials

    # Sign as ctx.client signs: a runner may hold that identity in a session, not as keys.
    frozen = ctx.client("opensearchserverless")._request_signer._credentials.get_frozen_credentials()
    credentials = Credentials(frozen.access_key, frozen.secret_key, frozen.token)
    auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
    target_url, route_headers = ctx.endpoint_route(endpoint)
    target = urlsplit(target_url)
    client = OpenSearch(
        hosts=[{"host": target.hostname, "port": target.port or (443 if target.scheme == "https" else 80)}],
        http_auth=auth,
        use_ssl=target.scheme == "https",
        verify_certs=True,
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=60,
    )
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                "bedrock-knowledge-base-default-vector": {
                    "type": "knn_vector",
                    "dimension": dimension,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                "AMAZON_BEDROCK_TEXT_CHUNK": {"type": "text"},
                "AMAZON_BEDROCK_METADATA": {"type": "text", "index": False},
            }
        },
    }
    last_exc = None
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(1.0, min(120.0, left - 5.0)))
    while True:
        try:
            client.indices.create(index=index_name, body=body)
            return
        except Exception as exc:  # noqa: BLE001 - AOSS data-plane access can lag policy propagation
            last_exc = exc
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    raise AssertionError(f"could not create AOSS vector index {index_name}: {last_exc}")


def _create_vector_knowledge_base(ctx) -> dict:
    bedrock = ctx.client("bedrock-agent")
    sts = ctx.client("sts")
    caller_arn = _policy_principal(ctx, sts.get_caller_identity()["Arn"])

    role_arn = _create_kb_role(ctx)
    collection = _create_aoss_collection(ctx, role_arn, caller_arn)
    index_name = _slug(ctx, "sim2real-idx-", max_len=28)
    _create_vector_index(ctx, collection["endpoint"], index_name, EMBEDDING_DIM)

    kb_config = {
        "type": "VECTOR",
        "vectorKnowledgeBaseConfiguration": {
            "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v2:0",
            "embeddingModelConfiguration": {
                "bedrockEmbeddingModelConfiguration": {"dimensions": EMBEDDING_DIM}
            },
        },
    }
    storage_config = {
        "type": "OPENSEARCH_SERVERLESS",
        "opensearchServerlessConfiguration": {
            "collectionArn": collection["arn"],
            "vectorIndexName": index_name,
            "fieldMapping": {
                "vectorField": "bedrock-knowledge-base-default-vector",
                "textField": "AMAZON_BEDROCK_TEXT_CHUNK",
                "metadataField": "AMAZON_BEDROCK_METADATA",
            },
        },
    }

    created = _retry_access_denied(
        lambda: bedrock.create_knowledge_base(
            name=_slug(ctx, "sim2real-kb-", max_len=40),
            roleArn=role_arn,
            knowledgeBaseConfiguration=kb_config,
            storageConfiguration=storage_config,
            tags={"sim2real": "knowledge-base-document-blob-round-trip"},
        )
    )["knowledgeBase"]
    kb_id = created["knowledgeBaseId"]
    ctx.on_cleanup(lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id))

    deadline = time.monotonic() + 300.0
    kb = created
    while time.monotonic() < deadline and kb["status"] not in ("ACTIVE", "FAILED"):
        time.sleep(2)
        kb = bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
    if kb["status"] != "ACTIVE":
        raise AssertionError(f"knowledge base {kb_id} never reached ACTIVE: {kb}")

    return {"id": kb_id, "arn": kb["knowledgeBaseArn"], "role_arn": role_arn, "caller_arn": caller_arn}


def _poll_data_source_available(ctx, kb_id: str, ds_id: str, timeout_s: float = 120.0) -> None:
    bedrock = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ds = bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]
        if ds["status"] == "AVAILABLE":
            return
        time.sleep(3)
    raise AssertionError(f"data source {ds_id} never became AVAILABLE")


def _poll_document_status(ctx, kb_id: str, ds_id: str, doc_id: str, timeout_s: float = 180.0) -> dict:
    bedrock = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    detail = None
    while time.monotonic() < deadline:
        resp = bedrock.get_knowledge_base_documents(
            knowledgeBaseId=kb_id,
            dataSourceId=ds_id,
            documentIdentifiers=[{"dataSourceType": "CUSTOM", "custom": {"id": doc_id}}],
        )
        details = resp.get("documentDetails", [])
        if details:
            detail = details[0]
            if detail["status"] in ("INDEXED", "FAILED", "IGNORED"):
                return detail
        time.sleep(5)
    raise AssertionError(f"document {doc_id} never reached a terminal status, last={detail}")


def _poll_for_marker_in_retrieval(ctx, runtime, kb_id: str, marker_text: str, timeout_s: float = 90.0) -> str:
    deadline = time.monotonic() + timeout_s
    combined = ""
    while time.monotonic() < deadline:
        resp = runtime.retrieve(
            knowledgeBaseId=kb_id,
            retrievalQuery={"text": marker_text},
            retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 5}},
        )
        combined = " ".join(r["content"]["text"] for r in resp.get("retrievalResults", []))
        if marker_text in combined:
            return combined
        time.sleep(2)
    return combined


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
