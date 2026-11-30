"""bedrock-kb-opensearchserverless-role-trust-missing-negative."""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any

import botocore

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "bedrock-kb-opensearchserverless-role-trust-missing-negative"
GROUP = "permission-boundary"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

VECTOR_FIELD = "vector_field"
TEXT_FIELD = "text_field"
METADATA_FIELD = "metadata_field"
EMBED_DIMS = 1536


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """CreateKnowledgeBase rejects a service role that trusts only lambda.amazonaws.com and
    creates no knowledge base, while the same collection/index accepts a role that trusts
    bedrock.amazonaws.com without any other change."""
    account_id = ctx.client("sts").get_caller_identity()["Account"]
    bad_role_name = ctx.unique_name("sim2real-lambda-role-")
    # A role that trusts only lambda.amazonaws.com -- the kind of role a Lambda
    # function's execution role would have -- mistakenly handed to CreateKnowledgeBase.
    bad_role_arn = _create_role(ctx, bad_role_name, "lambda.amazonaws.com")

    # The trust-policy check happens before Bedrock ever validates that the collection
    # or index exists, so a syntactically valid but never-provisioned collection ARN is
    # enough to observe it -- no real OpenSearch Serverless collection needs to exist.
    fake_coll_name = _aoss_name(ctx, "sim2real-trust-fake")
    fake_collection_arn = (
        f"arn:aws:aoss:{ctx.region}:{account_id}:collection/{fake_coll_name}"
    )
    fake_index_name = _aoss_name(ctx, "sim2real-trustix-fake")

    bad_kb_name = ctx.unique_name("sim2real-kb-badtrust-")
    code, message = _error_code(
        lambda: _create_knowledge_base_once(
            ctx, bad_kb_name, bad_role_arn, fake_collection_arn, fake_index_name
        )
    )
    assert code == "ValidationException", (
        f"expected ValidationException for a mistrusted role, got {code!r}: {message}"
    )
    assert message == "Bedrock Knowledge Base was unable to assume the given role. Provide the proper permissions and retry the request.", (
        f"expected the exact ValidationException message AWS returns, got {message!r}"
    )
    # The collection ARN is fake too, so ValidationException alone cannot separate "role trust
    # rejected" from "collection does not exist rejected" -- tie the message to the role/trust
    # relationship specifically, the way the retry guard elsewhere in this file already does.
    lowered = message.lower()
    assert "role" in lowered and ("assume" in lowered or "trust" in lowered), (
        f"expected the ValidationException to name the role's trust/assume relationship, not some "
        f"other validation failure (e.g. the fake collection ARN): {message}"
    )

    kb_names = {
        kb["name"]
        for kb in ctx.client("bedrock-agent")
        .list_knowledge_bases(maxResults=100)
        .get("knowledgeBaseSummaries", [])
    }
    assert bad_kb_name not in kb_names, (
        "a knowledge base must not exist after the role-trust rejection"
    )

    # --- positive control: identical collection/index, only the role's trust differs ---
    coll_name = _aoss_name(ctx, "sim2real-trust")
    good_role_name = ctx.unique_name("sim2real-kb-good-role-")
    good_role_arn = _create_role(ctx, good_role_name, "bedrock.amazonaws.com")
    caller_arn = _caller_arn(ctx)
    _create_encryption_policy(ctx, coll_name)
    cleanup_by: list[float] = []
    vpce_id = _private_vpc_endpoint(ctx, cleanup_by)
    _create_network_policy(ctx, coll_name, vpce_id)
    _create_data_access_policy(ctx, coll_name, [caller_arn, good_role_arn])

    coll = _create_vectorsearch_collection(ctx, coll_name, cleanup_by)
    detail = _wait_collection_active(ctx, coll["id"])
    _wait_vpc_endpoint_active(ctx, vpce_id)
    collection_arn = detail["arn"]
    endpoint = detail["collectionEndpoint"]

    index_name = _aoss_name(ctx, "sim2real-trustix")
    search_client = _make_search_client(ctx, endpoint)
    _create_vector_index(ctx, search_client, index_name)

    good_kb_name = ctx.unique_name("sim2real-kb-goodtrust-")
    kb = _create_knowledge_base(
        ctx, good_kb_name, good_role_arn, collection_arn, index_name
    )
    kb_id = kb["knowledgeBaseId"]
    bedrock_agent = ctx.client("bedrock-agent")
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: bedrock_agent.delete_knowledge_base(knowledgeBaseId=kb_id),
        lambda: bedrock_agent.get_knowledge_base(knowledgeBaseId=kb_id),
        _cleanup_deadline(cleanup_by),
    ))
    active = _wait_kb_status(ctx, kb_id, {"ACTIVE", "FAILED"})
    assert active["status"] == "ACTIVE", (
        f"properly-trusted role should let the knowledge base become ACTIVE: {active}"
    )


def _error_code(fn):
    try:
        fn()
    except botocore.exceptions.ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(
        "the call was expected to be refused but it SUCCEEDED -- a knowledge base was created "
        "for a role whose trust policy never names bedrock.amazonaws.com"
    )


def _aoss_name(ctx: Any, prefix: str) -> str:
    raw = ctx.unique_name(prefix).lower()
    raw = "".join(c if (c.isalnum() or c == "-") else "-" for c in raw)
    return raw[:32].rstrip("-")


def _caller_arn(ctx: Any) -> str:
    return _policy_principal(ctx, ctx.client("sts").get_caller_identity()["Arn"])


def _policy_principal(ctx: Any, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


def _create_role(ctx: Any, name: str, trust_service: str) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": trust_service},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "role-trust-missing-negative"}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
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
    policy = json.dumps(
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}
            ],
            "AWSOwnedKey": True,
        }
    )
    client.create_security_policy(name=name, type="encryption", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "encryption"))


def _create_network_policy(ctx: Any, coll_name: str, vpce_id: str) -> None:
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
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "network"))


def _delete_security_policy(ctx: Any, name: str, type_: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_security_policy(name=name, type=type_)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_data_access_policy(
    ctx: Any, coll_name: str, principal_arns: list[str]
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
    ctx.on_cleanup(lambda: _delete_access_policy(ctx, name))


def _delete_access_policy(ctx: Any, name: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_access_policy(name=name, type="data")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_vectorsearch_collection(ctx: Any, name: str, cleanup_by: list[float]) -> dict[str, str]:
    client = ctx.client("opensearchserverless")
    resp = client.create_collection(
        name=name,
        type="VECTORSEARCH",
        tags=[{"key": "sim2real", "value": "role-trust-missing-negative"}],
    )
    coll_id = resp["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, coll_id, cleanup_by))
    return {"id": coll_id}


def _delete_collection(ctx: Any, coll_id: str, cleanup_by: list[float]) -> None:
    """Delete the collection: gone is done; ConflictException (not yet ACTIVE or FAILED) is
    retried every 2 s to the run's cleanup deadline; anything else raises."""
    client = ctx.client("opensearchserverless")
    _delete_retrying(
        lambda: client.delete_collection(id=coll_id), "ResourceNotFoundException", "ConflictException",
        _cleanup_deadline(cleanup_by),
    )


def _wait_collection_active(
    ctx: Any, coll_id: str, timeout_s: float = 600.0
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


def _make_search_client(ctx: Any, endpoint: str, timeout: int = 30):
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection

    # Sign the data-plane calls with the credentials of a ctx-built client, so they run as
    # the same identity the collection's data access policy grants.
    credentials = ctx.client("opensearchserverless")._request_signer._credentials
    auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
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


def _create_vector_index(
    ctx: Any, search_client: Any, index_name: str, dims: int = EMBED_DIMS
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
    last_exc: Exception | None = None
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(1.0, min(120.0, left - 5.0)))
    while True:
        try:
            search_client.indices.create(index=index_name, body=body)
            return
        except Exception as exc:  # noqa: BLE001 - data access rule propagation is eventually consistent
            last_exc = exc
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    raise AssertionError(f"could not create vector index after retries: {last_exc}")


def _knowledge_base_kwargs(
    ctx: Any, name: str, role_arn: str, collection_arn: str, index_name: str
) -> dict[str, Any]:
    field_mapping = {
        "vectorField": VECTOR_FIELD,
        "textField": TEXT_FIELD,
        "metadataField": METADATA_FIELD,
    }
    return {
        "name": name,
        "roleArn": role_arn,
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


def _create_knowledge_base_once(
    ctx: Any, name: str, role_arn: str, collection_arn: str, index_name: str
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    resp = bedrock_agent.create_knowledge_base(
        **_knowledge_base_kwargs(ctx, name, role_arn, collection_arn, index_name)
    )
    return resp["knowledgeBase"]


def _create_knowledge_base(
    ctx: Any,
    name: str,
    role_arn: str,
    collection_arn: str,
    index_name: str,
    timeout_s: float = 180.0,
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = bedrock_agent.create_knowledge_base(
                **_knowledge_base_kwargs(
                    ctx, name, role_arn, collection_arn, index_name
                )
            )
            return resp["knowledgeBase"]
        except botocore.exceptions.ClientError as exc:
            last_err = exc
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            # A just-created index reaches the knowledge base's view of the collection late.
            if code == "ValidationException" and (
                "assume" in msg or "role" in msg or "no such index" in msg
            ):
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


def _private_vpc_endpoint(ctx: Any, cleanup_by: list[float]) -> str:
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


def _wait_vpc_endpoint_active(ctx: Any, vpce_id: str) -> None:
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
