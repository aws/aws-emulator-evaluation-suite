"""bedrock-kb-opensearchserverless-network-policy-missing-negative."""
from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any

import botocore

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "bedrock-kb-opensearchserverless-network-policy-missing-negative"
GROUP = "permission-boundary"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

VECTOR_FIELD = "vector_field"
TEXT_FIELD = "text_field"
METADATA_FIELD = "metadata_field"
EMBED_DIMS = 1536


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


@tags("axis:rejection", "cap:c4", "cap:c7", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """An ACTIVE collection with encryption and data access policies but no network policy rejects every
    data-plane request with 401 AuthenticationException; adding only a network policy makes the same
    request, and a knowledge base on that collection and index, succeed."""
    coll_name = _aoss_name(ctx, "sim2real-net")
    role_name = ctx.unique_name("sim2real-kb-role-")
    role_arn = _create_kb_role(ctx, role_name)
    caller_arn = _caller_arn(ctx)

    vpce_id = _create_private_vpc_endpoint(ctx)
    _create_encryption_policy(ctx, coll_name)
    # Deliberately no network policy is created here.
    _create_data_access_policy(ctx, coll_name, [caller_arn, role_arn])

    coll = _create_vectorsearch_collection(ctx, coll_name)
    detail = _wait_collection_active(ctx, coll["id"])
    _wait_vpc_endpoint_active(ctx, vpce_id)
    collection_arn = detail["arn"]
    endpoint = detail["collectionEndpoint"]
    index_name = _aoss_name(ctx, "sim2real-netix")

    # --- negative: no network policy => every data-plane request is denied ---
    search_client = _make_search_client(ctx, endpoint, timeout=25)
    raised: Exception | None = None
    try:
        search_client.indices.create(index=index_name, body=_index_body())
    except Exception as exc:  # noqa: BLE001 - this is exactly the denial under test
        raised = exc
    assert raised is not None, "expected the request to fail without a matching network policy"
    assert _is_network_policy_denial(raised), (
        f"expected opensearchpy AuthenticationException(401) without a matching network policy, got {raised!r}"
    )

    assert not _index_exists(search_client, index_name), "the index must not exist while the network policy denies data-plane access"

    # --- positive control: add only a network policy, everything else unchanged ---
    _create_network_policy(ctx, coll_name, vpce_id)
    search_client2 = _make_search_client(ctx, endpoint, timeout=30)
    _create_vector_index_with_retries(ctx, search_client2, index_name)
    assert _index_exists(search_client2, index_name), "index creation should succeed once a network policy exists"

    kb_name = ctx.unique_name("sim2real-kb-")
    kb = _create_knowledge_base(ctx, kb_name, role_arn, collection_arn, index_name)
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda: ctx.client("bedrock-agent").delete_knowledge_base(knowledgeBaseId=kb_id))
    active = _wait_kb_status(ctx, kb_id, {"ACTIVE", "FAILED"})
    assert active["status"] == "ACTIVE", f"knowledge base should become ACTIVE once the collection is reachable: {active}"


def _is_network_policy_denial(exc: Exception) -> bool:
    # Measured on real AWS (us-west-2): a data-plane request to a collection with no matching
    # network policy is rejected at the proxy layer with a 401, surfaced by opensearch-py as
    # AuthenticationException(401, ...) -- not a socket-level timeout or connection refusal.
    from opensearchpy.exceptions import AuthenticationException

    return isinstance(exc, AuthenticationException) and getattr(exc, "status_code", None) == 401


def _index_body(dims: int = EMBED_DIMS) -> dict[str, Any]:
    return {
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


def _index_exists(search_client: Any, index_name: str) -> bool:
    try:
        return bool(search_client.indices.exists(index=index_name))
    except Exception:  # noqa: BLE001 - a denied/unreachable collection raises, meaning "doesn't exist" for our purposes
        return False


def _create_vector_index_with_retries(ctx: Any, search_client: Any, index_name: str) -> None:
    last_exc: Exception | None = None
    left = ctx.time_left()
    deadline = time.monotonic() + (150.0 if left is None else min(150.0, left))
    while time.monotonic() < deadline:
        try:
            search_client.indices.create(index=index_name, body=_index_body())
            return
        except Exception as exc:  # noqa: BLE001 - network/data-access propagation is eventually consistent
            last_exc = exc
            time.sleep(2)
    raise AssertionError(f"could not create vector index after network policy was added: {last_exc}")


def _aoss_name(ctx: Any, prefix: str) -> str:
    raw = ctx.unique_name(prefix).lower()
    raw = "".join(c if (c.isalnum() or c == "-") else "-" for c in raw)
    return raw[:32].rstrip("-")


def _caller_arn(ctx: Any) -> str:
    return _policy_principal(ctx, ctx.client("sts").get_caller_identity()["Arn"])


def _create_kb_role(ctx: Any, name: str) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(policy_doc))
    return role["Arn"]


def _delete_role(ctx: Any, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_encryption_policy(ctx: Any, coll_name: str) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-enc")
    policy = json.dumps({"Rules": [{"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}], "AWSOwnedKey": True})
    client.create_security_policy(name=name, type="encryption", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "encryption"))


def _create_network_policy(ctx: Any, coll_name: str, vpce_id: str) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-net2")
    policy = json.dumps(
        [
            {
                "Description": "private access added as the fix in the negative check",
                "Rules": [
                    {"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]},
                ],
                "AllowFromPublic": False,
                "SourceVPCEs": [vpce_id],
                "SourceServices": ["bedrock.amazonaws.com"],
            }
        ]
    )
    client.create_security_policy(name=name, type="network", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "network"))


def _delete_security_policy(ctx: Any, name: str, type_: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_security_policy(name=name, type=type_)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_data_access_policy(ctx: Any, coll_name: str, principal_arns: list[str]) -> None:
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
                        "Permission": ["aoss:CreateCollectionItems", "aoss:DescribeCollectionItems", "aoss:UpdateCollectionItems"],
                    },
                ],
                "Principal": principal_arns,
            }
        ]
    )
    client.create_access_policy(name=name, type="data", policy=policy)
    ctx.on_cleanup(lambda: _delete_access_policy(ctx, name))


def _delete_access_policy(ctx: Any, name: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_access_policy(name=name, type="data")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_vectorsearch_collection(ctx: Any, name: str) -> dict[str, str]:
    client = ctx.client("opensearchserverless")
    resp = client.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": "true"}]
    )
    coll_id = resp["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, coll_id))
    return {"id": coll_id}


def _delete_collection(ctx: Any, coll_id: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_collection(id=coll_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_collection_active(ctx: Any, coll_id: str, timeout_s: float = 600.0) -> dict[str, Any]:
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


def _make_search_client(ctx: Any, endpoint: str, timeout: int = 30):
    from opensearchpy import OpenSearch, RequestsHttpConnection
    from botocore.credentials import Credentials

    # Sign with the identity ctx.client signs with; an ambient boto3.Session() may
    # resolve another identity, and a runner may hold it only in a session, not as keys.
    frozen = ctx.client("opensearchserverless")._request_signer._credentials.get_frozen_credentials()
    credentials = Credentials(frozen.access_key, frozen.secret_key, frozen.token)
    try:
        from opensearchpy import AWSV4SignerAuth

        auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
    except ImportError:
        from requests_aws4auth import AWS4Auth

        auth = AWS4Auth(
            credentials.access_key, credentials.secret_key, ctx.region, "aoss", session_token=credentials.token
        )
    # The collection endpoint the target published, dialed at its own scheme, host and port.
    target = urllib.parse.urlsplit(ctx.endpoint_url(endpoint))
    secure = target.scheme == "https"
    verify = ctx.http_verify
    return OpenSearch(
        hosts=[{"host": target.hostname, "port": target.port or (443 if secure else 80)}],
        http_auth=auth,
        use_ssl=secure,
        verify_certs=verify is not False,
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
        connection_class=RequestsHttpConnection,
        timeout=timeout,
        max_retries=0,
        retry_on_timeout=False,
    )


def _knowledge_base_kwargs(ctx: Any, name: str, role_arn: str, collection_arn: str, index_name: str) -> dict[str, Any]:
    field_mapping = {"vectorField": VECTOR_FIELD, "textField": TEXT_FIELD, "metadataField": METADATA_FIELD}
    return {
        "name": name,
        "roleArn": role_arn,
        "tags": {"sim2real": "true"},
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1"
            },
        },
        "storageConfiguration": {
            "type": "OPENSEARCH_SERVERLESS",
            "opensearchServerlessConfiguration": {
                "collectionArn": collection_arn,
                "vectorIndexName": index_name,
                "fieldMapping": field_mapping,
            },
        },
    }


def _create_knowledge_base(
    ctx: Any, name: str, role_arn: str, collection_arn: str, index_name: str, timeout_s: float = 180.0
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = bedrock_agent.create_knowledge_base(**_knowledge_base_kwargs(ctx, name, role_arn, collection_arn, index_name))
            return resp["knowledgeBase"]
        except botocore.exceptions.ClientError as exc:
            last_err = exc
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            # IAM role propagation, and a just-created AOSS index not yet visible to Bedrock.
            if code == "ValidationException" and ("assume" in msg or "role" in msg or "no such index" in msg):
                time.sleep(2)
                continue
            raise
    raise last_err  # type: ignore[misc]


def _wait_kb_status(ctx: Any, kb_id: str, target_statuses: set[str], timeout_s: float = 180.0) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        kb = bedrock_agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
        if kb["status"] in target_statuses:
            return kb
        time.sleep(5)
    raise AssertionError(f"knowledge base never reached {target_statuses}")


#: OpenSearch Serverless VPC endpoints usually turn ACTIVE within a few minutes of their create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0
#: The suite's cleanup budget (900 s) less a margin; every endpoint teardown of a run shares it.
_VPCE_TEARDOWN_S = 840.0


def _create_private_vpc_endpoint(ctx) -> str:
    """An OpenSearch Serverless VPC endpoint in the run network's private subnets; its group admits
    tcp/443 only from the in-VPC runner. Teardowns delete both."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    aoss = ctx.client("opensearchserverless")

    held: list[float] = []

    def until() -> float:
        if not held:
            held.append(time.monotonic() + _VPCE_TEARDOWN_S)
        return held[0]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real OpenSearch Serverless VPC endpoint",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "true"}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_vpce_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        "DependencyViolation", until(),
    ))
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
        _retry_vpce_delete(
            lambda: aoss.delete_vpc_endpoint(id=vpce_id), "ResourceNotFoundException",
            "ConflictException", until(),
        )
        while details := aoss.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails"):
            if time.monotonic() >= until():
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


def _retry_vpce_delete(delete, gone_code: str, busy_code: str, deadline: float) -> None:
    """Run one teardown delete: its not-found code is done, its in-use code retries every 2 s to
    the deadline, anything else raises."""
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
