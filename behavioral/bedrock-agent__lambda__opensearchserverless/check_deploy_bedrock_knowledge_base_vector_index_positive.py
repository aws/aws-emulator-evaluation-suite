"""deploy-bedrock-knowledge-base-vector-index-positive."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError
import botocore.exceptions

CHECK = "deploy-bedrock-knowledge-base-vector-index-positive"
GROUP = "deployment-order"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "concern:representation",
    "dp:endpoint",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """Creating the OpenSearch Serverless collection and its vector index BEFORE creating the
    dependent Bedrock knowledge base lets the knowledge base reach ACTIVE on the first attempt,
    correctly cross-referenced to the collection and index it depends on."""
    kb_role_arn = _create_kb_role(ctx)
    caller_arn = _policy_principal(ctx, ctx.client("sts").get_caller_identity()["Arn"])

    # Step 1: collection must exist and be ACTIVE first.
    cleanup_by: list[float] = []
    collection = _create_oss_collection(ctx, [kb_role_arn, caller_arn], cleanup_by)
    assert collection["status"] == "ACTIVE", (
        f"collection did not reach ACTIVE, got {collection['status']!r}"
    )

    # Step 2: the vector index must exist in that collection before the knowledge base
    # references it. Index visibility after a PUT is eventually consistent, so this is a
    # bounded retry (never a blind sleep) against an independent HEAD read.
    index_name = "sim2r-idx-" + _oss_uid(ctx)
    _create_vector_index(ctx, collection["endpoint"], index_name)
    host = collection["endpoint"].replace("https://", "").rstrip("/")
    exists_status = _poll_until(
        lambda: _aoss_signed_request(ctx, "HEAD", host, f"/{index_name}")[0],
        lambda status: status == 200,
        timeout_s=60,
        interval_s=5,
        description="vector index visible via HEAD right before knowledge base creation",
    )
    assert exists_status == 200, (
        "vector index does not exist right before knowledge base creation"
    )

    # Step 3: only now create the knowledge base referencing the pre-existing collection+index.
    ba = ctx.client("bedrock-agent")
    kb = _create_knowledge_base(ctx, ba, kb_role_arn, collection["arn"], index_name)
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: ba.delete_knowledge_base(knowledgeBaseId=kb_id),
        lambda: ba.get_knowledge_base(knowledgeBaseId=kb_id),
        _cleanup_deadline(cleanup_by),
    ))

    final = _poll_until(
        lambda: ba.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda k: k["status"] in ("ACTIVE", "FAILED"),
        timeout_s=180,
        interval_s=5,
        description="knowledge base ACTIVE",
    )
    assert final["status"] == "ACTIVE", (
        f"knowledge base ended in {final['status']} despite correct deploy order"
    )
    storage = final["storageConfiguration"]["opensearchServerlessConfiguration"]
    assert storage["collectionArn"] == collection["arn"], (
        f"expected collectionArn {collection['arn']!r}, got {storage['collectionArn']!r}"
    )
    assert storage["vectorIndexName"] == index_name, (
        f"expected vectorIndexName {index_name!r}, got {storage['vectorIndexName']!r}"
    )


def _poll_until(
    probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"
):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{description} not met within {timeout_s}s. Last result: {last!r}"
    )


def _oss_uid(ctx) -> str:
    raw = ctx.unique_name("z").lower()
    token = re.sub(r"[^a-z0-9]", "", raw)
    return (token[-12:] if len(token) > 12 else token) or "a1b2c3"


def _create_kb_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-xsvc-kbrole-")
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
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1",
            },
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": "*"},
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="kb-inline", PolicyDocument=json.dumps(policy)
    )
    ctx.on_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-inline")
    )
    return role["Arn"]


def _create_knowledge_base(
    ctx,
    ba,
    role_arn: str,
    collection_arn: str,
    index_name: str,
    timeout_s: float = 60.0,
) -> dict:
    """IAM role/policy propagation is eventually consistent, so a ValidationException naming the
    trust/assume relationship is retried on a bounded deadline rather than preceded by a blind sleep."""
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return ba.create_knowledge_base(
                name=ctx.unique_name("sim2real-xsvc-kb-"),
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
                        "fieldMapping": {
                            "vectorField": "bedrock-kb-vector",
                            "textField": "AMAZON_BEDROCK_TEXT_CHUNK",
                            "metadataField": "AMAZON_BEDROCK_METADATA",
                        },
                    },
                },
            )["knowledgeBase"]
        except botocore.exceptions.ClientError as exc:
            last_exc = exc
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            if code == "ValidationException" and ("assume" in msg or "role" in msg):
                time.sleep(5)
                continue
            raise
    raise AssertionError(
        f"knowledge base never accepted the KB role within {timeout_s}s: {last_exc}"
    )


def _create_oss_collection(ctx, principal_arns: list[str], cleanup_by: list[float]) -> dict[str, str]:
    oss = ctx.client("opensearchserverless")
    vpce_id = _private_vpc_endpoint(ctx, cleanup_by)
    uid = _oss_uid(ctx)
    col_name = f"sim2r-{uid}"
    enc_name = f"sim2r-e-{uid}"
    net_name = f"sim2r-n-{uid}"
    acc_name = f"sim2r-a-{uid}"

    oss.create_security_policy(
        name=enc_name,
        type="encryption",
        policy=json.dumps(
            {
                "Rules": [
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{col_name}"],
                    }
                ],
                "AWSOwnedKey": True,
            }
        ),
    )
    ctx.on_cleanup(lambda: oss.delete_security_policy(name=enc_name, type="encryption"))

    oss.create_security_policy(
        name=net_name,
        type="network",
        policy=json.dumps(
            [
                {
                    "Description": "private access through the check's VPC endpoint and for Bedrock",
                    "Rules": [
                        {
                            "ResourceType": "collection",
                            "Resource": [f"collection/{col_name}"],
                        },
                    ],
                    "AllowFromPublic": False,
                    "SourceVPCEs": [vpce_id],
                    "SourceServices": ["bedrock.amazonaws.com"],
                }
            ]
        ),
    )
    ctx.on_cleanup(lambda: oss.delete_security_policy(name=net_name, type="network"))

    created = oss.create_collection(
        name=col_name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )["createCollectionDetail"]
    collection_id = created["id"]
    # A collection still CREATING answers DeleteCollection with ConflictException.
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: oss.delete_collection(id=collection_id), "ResourceNotFoundException", "ConflictException",
        _cleanup_deadline(cleanup_by),
    ))

    # AOSS's enforcement matches Permission entries as exact strings — "aoss:*" is accepted by
    # the API schema but grants nothing, so every permission the check needs is enumerated.
    oss.create_access_policy(
        name=acc_name,
        type="data",
        policy=json.dumps(
            [
                {
                    "Rules": [
                        {
                            "ResourceType": "collection",
                            "Resource": [f"collection/{col_name}"],
                            "Permission": [
                                "aoss:CreateCollectionItems",
                                "aoss:DescribeCollectionItems",
                                "aoss:UpdateCollectionItems",
                            ],
                        },
                        {
                            "ResourceType": "index",
                            "Resource": [f"index/{col_name}/*"],
                            "Permission": [
                                "aoss:CreateIndex",
                                "aoss:DescribeIndex",
                                "aoss:UpdateIndex",
                                "aoss:DeleteIndex",
                                "aoss:ReadDocument",
                                "aoss:WriteDocument",
                            ],
                        },
                    ],
                    "Principal": principal_arns,
                }
            ]
        ),
    )
    ctx.on_cleanup(lambda: oss.delete_access_policy(name=acc_name, type="data"))

    detail = _poll_until(
        lambda: oss.batch_get_collection(ids=[collection_id])["collectionDetails"][0],
        lambda d: d["status"] in ("ACTIVE", "FAILED"),
        timeout_s=300,
        interval_s=10,
        description="OSS collection ACTIVE",
    )
    if detail["status"] != "ACTIVE":
        raise AssertionError(f"collection ended in {detail['status']}")
    _wait_vpc_endpoint_active(ctx, vpce_id)
    return {
        "id": collection_id,
        "arn": detail["arn"],
        "endpoint": detail["collectionEndpoint"],
        "name": col_name,
        "status": detail["status"],
    }


def _aoss_signed_request(ctx, method: str, host: str, path: str, body_dict=None):
    client = ctx.client("opensearchserverless")
    creds = client._request_signer._credentials
    url, route_headers = ctx.endpoint_route(f"{host}{path}")
    data = json.dumps(body_dict).encode() if body_dict is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    headers["x-amz-content-sha256"] = hashlib.sha256(data or b"").hexdigest()
    headers.update(route_headers)  # signed, so the signature covers the collection's host
    request = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, "aoss", ctx.region).add_auth(request)
    req = urllib.request.Request(
        url, data=data, headers=dict(request.headers.items()), method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            body = resp.read().decode() or "{}"
            return resp.status, (json.loads(body) if body.strip() else {})
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = {"raw": body}
        return e.code, parsed


def _create_vector_index(ctx, endpoint: str, index_name: str, dims: int = 1536) -> None:
    host = endpoint.replace("https://", "").rstrip("/")
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                "bedrock-kb-vector": {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"engine": "faiss", "name": "hnsw", "space_type": "l2"},
                },
                "AMAZON_BEDROCK_TEXT_CHUNK": {"type": "text"},
                "AMAZON_BEDROCK_METADATA": {"type": "text", "index": False},
            }
        },
    }
    # The data-access policy is eventually consistent, so the first PUT against a freshly-created
    # collection can race its propagation and see 403 before it settles; until the network policy
    # reaches the VPC endpoint, the connection can also drop.
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(1.0, min(120.0, left - 5.0)))
    status, resp = None, None
    while time.monotonic() < deadline:
        try:
            status, resp = _aoss_signed_request(ctx, "PUT", host, f"/{index_name}", body)
        except (urllib.error.URLError, ConnectionError) as exc:
            status, resp = None, exc
        else:
            if status in (200, 201):
                return
            if status != 403:
                raise AssertionError(f"vector index creation failed: {status} {resp}")
        time.sleep(2)
    raise AssertionError(
        f"vector index creation still forbidden after data-access-policy propagation window: {status} {resp}"
    )


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


#: The suite's cleanup budget; the retries of every teardown of one run share one deadline in it.
_CLEANUP_BUDGET_S = 900.0

#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0


def _cleanup_deadline(cleanup_by: list[float]) -> float:
    """The run's one teardown deadline, started by the first teardown that asks for it."""
    if not cleanup_by:
        cleanup_by.append(time.monotonic() + _CLEANUP_BUDGET_S)
    return cleanup_by[0]


def _delete_retrying(delete, gone_code: str, busy_code: str, deadline: float) -> None:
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


def _delete_until_gone(delete, read, deadline: float) -> None:
    """Delete a Bedrock resource (not-found is done, ConflictException retries every 2 s), then poll
    its read every 2 s until it answers ResourceNotFoundException; the deadline raises."""
    _delete_retrying(delete, "ResourceNotFoundException", "ConflictException", deadline)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise RuntimeError("a deleted Bedrock resource still exists at the cleanup deadline")
        time.sleep(2)


def _private_vpc_endpoint(ctx, cleanup_by: list[float]) -> str:
    """An OpenSearch Serverless VPC endpoint in the run's private subnets whose security group
    admits only the in-VPC runner on 443; the collection's network policy admits only it."""
    aoss = ctx.client("opensearchserverless")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearch serverless vpc endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound", "DependencyViolation",
        _cleanup_deadline(cleanup_by),
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    vpce_id = aoss.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-aoss-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids[:2],
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _delete_vpc_endpoint() -> None:
        by = _cleanup_deadline(cleanup_by)
        _delete_retrying(
            lambda: aoss.delete_vpc_endpoint(id=vpce_id), "ResourceNotFoundException", "ConflictException", by
        )
        while aoss.batch_get_vpc_endpoint(ids=[vpce_id])["vpcEndpointDetails"]:
            if time.monotonic() >= by:
                raise RuntimeError(f"VPC endpoint {vpce_id} still exists at the cleanup deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_vpc_endpoint)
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
