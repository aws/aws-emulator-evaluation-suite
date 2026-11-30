"""resource-policy-round-trip-enforced."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from behavioral_harness import tags

CHECK = "resource-policy-round-trip-enforced"
GROUP = "server-side"
SERVICES = ["bedrock-agent"]

EMBEDDING_DIM = 1024
_MANAGED_ONLY_MESSAGE = "Resource policies are only supported for MANAGED type knowledge bases."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """Put/Get/DeleteResourcePolicy each reject a VECTOR-type knowledge base on every call with a
    ValidationException naming the MANAGED-type restriction on resource-based policies."""
    bedrock = ctx.client("bedrock-agent")
    kb = _create_vector_knowledge_base(ctx)
    kb_arn = kb["arn"]

    # Positive control: the account/credentials are otherwise healthy for this exact resource via
    # an independent read (GetKnowledgeBase), so the refusal below is not a blanket AccessDenied.
    described = bedrock.get_knowledge_base(knowledgeBaseId=kb["id"])["knowledgeBase"]
    assert described["knowledgeBaseArn"] == kb_arn, (
        f"expected GetKnowledgeBase to describe {kb_arn}, got {described['knowledgeBaseArn']}"
    )

    policy_v1 = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowRetrieve",
            "Effect": "Allow",
            "Principal": {"AWS": kb["caller_arn"]},
            "Action": "bedrock:Retrieve",
            "Resource": kb_arn,
        }],
    }
    code1, message1 = _error(
        lambda: bedrock.put_resource_policy(resourceArn=kb_arn, policy=json.dumps(policy_v1))
    )
    assert code1 == "ValidationException", (
        f"expected ValidationException rejecting PutResourcePolicy on a VECTOR-type knowledge "
        f"base, got {code1}: {message1}"
    )
    assert message1 == _MANAGED_ONLY_MESSAGE, message1

    # Effect absent: an independent read shows nothing was stored -- refused identically, not
    # ResourceNotFoundException (there was never a policy to find).
    absent_code, absent_message = _error(
        lambda: bedrock.get_resource_policy(resourceArn=kb_arn)
    )
    assert absent_code == "ValidationException", (
        f"expected GetResourcePolicy to refuse a VECTOR-type knowledge base the same way, "
        f"got {absent_code}: {absent_message}"
    )
    assert absent_message == _MANAGED_ONLY_MESSAGE, absent_message

    # Deterministic, not a one-off: the identical PutResourcePolicy call is refused again the same
    # way, and DeleteResourcePolicy -- on a policy that was never stored -- is refused too.
    code2, message2 = _error(
        lambda: bedrock.put_resource_policy(resourceArn=kb_arn, policy=json.dumps(policy_v1))
    )
    assert code2 == "ValidationException", (
        f"expected the repeated PutResourcePolicy to be refused identically, got {code2}: {message2}"
    )
    assert message2 == _MANAGED_ONLY_MESSAGE, message2

    # DeleteResourcePolicy on a policy that was never (and can never be) stored is also refused.
    delete_code, delete_message = _error(
        lambda: bedrock.delete_resource_policy(resourceArn=kb_arn)
    )
    assert delete_code == "ValidationException", (
        f"expected DeleteResourcePolicy on a VECTOR-type knowledge base to be refused the same way, "
        f"got {delete_code}: {delete_message}"
    )
    assert delete_message == _MANAGED_ONLY_MESSAGE, delete_message


def _error(fn):
    """Return (Error.Code, Error.Message) of the ClientError fn raises; an unexpected success raises."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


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


def _slug(ctx, prefix: str, max_len: int = 32) -> str:
    name = ctx.unique_name(prefix).lower()
    name = re.sub(r"[^a-z0-9-]", "-", name)
    name = re.sub(r"-+", "-", name).strip("-")
    return name[:max_len].rstrip("-")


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
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
        name=cname, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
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
    # Sign the OpenSearch data-plane calls with the credentials of a ctx-built client, so the
    # index is created as the same identity the rest of the check runs as.
    credentials = ctx.client("sts")._request_signer._credentials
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
    # A fresh collection endpoint can take minutes to resolve in DNS, on top of policy propagation.
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(1.0, min(300.0, left - 5.0)))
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
    caller_arn = sts.get_caller_identity()["Arn"]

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
            tags={"sim2real": CHECK},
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

    return {
        "id": kb_id,
        "arn": kb["knowledgeBaseArn"],
        "role_arn": role_arn,
        "caller_arn": caller_arn,
    }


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
