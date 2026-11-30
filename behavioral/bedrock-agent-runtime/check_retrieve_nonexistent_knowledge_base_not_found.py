"""retrieve-nonexistent-knowledge-base-not-found."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-nonexistent-knowledge-base-not-found"
GROUP = "error-semantics"
SERVICES = ["bedrock-agent-runtime"]

_EMBED_MODEL_ID = "amazon.titan-embed-text-v2:0"
_EMBED_DIM = 1024
_VECTOR_FIELD = "vector_field"
_TEXT_FIELD = "text_field"
_METADATA_FIELD = "metadata_field"
_INDEX_NAME = "sim2real-kb-index"


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """Retrieve against a real ACTIVE knowledge base succeeds, and the identical call against a
    well-formed but never-provisioned knowledgeBaseId returns ResourceNotFoundException rather
    than any other rejection."""
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection

    region = ctx.region
    sts = ctx.client("sts")
    identity = sts.get_caller_identity()
    account_id = identity["Account"]
    caller_arn = _policy_principal(ctx, identity["Arn"])

    collection_name, collection_arn, endpoint = _create_opensearch_collection(ctx)
    kb_role_arn = _create_kb_role(ctx, region, account_id, collection_arn)
    _create_data_access_policy(ctx, collection_name, kb_role_arn, caller_arn)

    # Sign as ctx.client signs: a runner may hold that identity in a session, not as keys.
    frozen = ctx.client("opensearchserverless")._request_signer._credentials.get_frozen_credentials()
    creds = Credentials(frozen.access_key, frozen.secret_key, frozen.token)
    auth = AWSV4SignerAuth(creds, region, "aoss")
    host = endpoint.replace("https://", "").replace("http://", "")
    target_url, route_headers = ctx.endpoint_route(host)
    target = urlsplit(target_url)
    aoss_client = OpenSearch(
        hosts=[{"host": target.hostname, "port": target.port or (443 if target.scheme == "https" else 80)}],
        http_auth=auth,
        use_ssl=target.scheme == "https",
        verify_certs=True,
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=30,
    )
    _create_vector_index(aoss_client)

    bedrock_agent = ctx.client("bedrock-agent")
    embedding_model_arn = f"arn:aws:bedrock:{region}::foundation-model/{_EMBED_MODEL_ID}"
    kb_id = _create_knowledge_base(
        ctx, bedrock_agent, kb_role_arn, embedding_model_arn, collection_arn
    )
    ctx.on_cleanup(lambda: _delete_knowledge_base(ctx, kb_id))
    _wait_kb_status(ctx, kb_id, {"ACTIVE"})

    runtime = ctx.client("bedrock-agent-runtime")

    # Positive control: the same call shape against the real, ACTIVE knowledge base
    # succeeds. It has no ingested data source, so an empty result set is expected --
    # what matters is that the call itself is accepted rather than rejected.
    control = runtime.retrieve(
        knowledgeBaseId=kb_id, retrievalQuery={"text": "what is the refund policy?"}
    )
    assert "retrievalResults" in control, (
        f"Retrieve against the real, ACTIVE knowledge base {kb_id!r} did not return a "
        f"retrievalResults field: {control!r}"
    )

    bogus_kb_id = _derive_bogus_kb_id(kb_id)
    code, message = _error(
        lambda: runtime.retrieve(
            knowledgeBaseId=bogus_kb_id,
            retrievalQuery={"text": "what is the refund policy?"},
        )
    )
    assert code == "ResourceNotFoundException", (
        f"Retrieve against never-provisioned knowledgeBaseId {bogus_kb_id!r} (derived from "
        f"the real, working knowledge base {kb_id!r}) returned {code!r}, expected "
        f"ResourceNotFoundException"
    )
    expected_message = f"Knowledge Base with id {bogus_kb_id} does not exist"
    assert message == expected_message, (
        f"expected message {expected_message!r}, got {message!r}"
    )


def _error(fn):
    """Call fn(); return its botocore error (code, message). An unexpected SUCCESS raises, because
    an emulator ACCEPTING a nonexistent knowledgeBaseId is the strongest signal available
    and must not be reported as an error-code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a rejection, but the call SUCCEEDED and returned {result!r}")


def _derive_bogus_kb_id(real_id: str) -> str:
    """A well-formed (<=10 alnum chars) id that cannot collide with the real one:
    reverse it, and fall back to a first-character swap in the (astronomically
    unlikely) case that the id is a palindrome."""
    bogus = real_id[::-1]
    if bogus == real_id:
        swapped = ("1" if real_id[0] != "1" else "2") + real_id[1:]
        bogus = swapped
    assert bogus != real_id, f"derived bogus id {bogus!r} collided with the real id {real_id!r}"
    return bogus


def _create_opensearch_collection(ctx):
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
    cleanup_by: list[float] = []
    vpce_id = _private_vpc_endpoint(ctx, cleanup_by)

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

    created = aoss.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )["createCollectionDetail"]
    collection_id = created["id"]
    collection_arn = created["arn"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, collection_id, cleanup_by))

    # A VECTORSEARCH collection can stay CREATING for several minutes on AWS.
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else min(600.0, left))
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
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


#: The suite's cleanup budget; the retries of every teardown of one run share one deadline in it.
_CLEANUP_BUDGET_S = 900.0


def _cleanup_deadline(cleanup_by: list[float]) -> float:
    """The run's one teardown deadline, started by the first teardown that asks for it."""
    if not cleanup_by:
        cleanup_by.append(time.monotonic() + _CLEANUP_BUDGET_S)
    return cleanup_by[0]


def _delete_collection(ctx, collection_id: str, cleanup_by: list[float]) -> None:
    """Delete the collection: gone is done; ConflictException (not yet ACTIVE or FAILED) is
    retried every 2 s to the run's cleanup deadline; anything else raises."""
    deadline = _cleanup_deadline(cleanup_by)
    while True:
        try:
            ctx.client("opensearchserverless").delete_collection(id=collection_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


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
    # No fixed sleep here: _create_vector_index's own bounded retry loop absorbs
    # the data-access-policy propagation delay on its first attempt(s).


def _delete_access_policy(ctx, policy_name: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_access_policy(name=policy_name, type="data")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_kb_role(ctx, region: str, account_id: str, collection_arn: str) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-kbrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": collection_arn},
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{region}::foundation-model/{_EMBED_MODEL_ID}",
            },
        ],
    }
    policy_name = "sim2real-kbpolicy"
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _delete_inline_policy(ctx, role_name, policy_name))
    return role_arn


def _create_knowledge_base(ctx, bedrock_agent, kb_role_arn, embedding_model_arn, collection_arn):
    """CreateKnowledgeBase, retrying while the freshly created role's trust policy and
    inline policy propagate (Bedrock validates it can assume the role at creation time)."""
    deadline = time.monotonic() + 60.0
    last_err = None
    while time.monotonic() < deadline:
        try:
            return bedrock_agent.create_knowledge_base(
                name=ctx.unique_name("sim2real-kb-"),
                roleArn=kb_role_arn,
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
                tags={"sim2real": CHECK},
            )["knowledgeBase"]["knowledgeBaseId"]
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in ("ValidationException", "AccessDeniedException"):
                last_err = exc
                time.sleep(5)
                continue
            raise
    raise AssertionError(f"could not create knowledge base after role propagation wait: {last_err}")


def _delete_role(ctx, role_name: str) -> None:
    try:
        ctx.client("iam").delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _delete_inline_policy(ctx, role_name: str, policy_name: str) -> None:
    try:
        ctx.client("iam").delete_role_policy(RoleName=role_name, PolicyName=policy_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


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
    deadline = time.monotonic() + 60.0
    last_err = None
    while time.monotonic() < deadline:
        try:
            aoss_client.indices.create(index=_INDEX_NAME, body=body)
            return
        except Exception as err:  # noqa: BLE001 - opensearch-py raises its own exception types
            last_err = err
            time.sleep(5)
    raise AssertionError(f"vector index {_INDEX_NAME} could not be created: {last_err}")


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


def _delete_knowledge_base(ctx, kb_id: str) -> None:
    try:
        ctx.client("bedrock-agent").delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0


def _private_vpc_endpoint(ctx, cleanup_by: list[float]) -> str:
    """An OpenSearch Serverless VPC endpoint in the run's private subnets whose security group
    admits only the in-VPC runner on 443; the collection's network policy admits only it."""
    aoss = ctx.client("opensearchserverless")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    def deadline() -> float:
        return _cleanup_deadline(cleanup_by)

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
