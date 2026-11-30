"""knowledge-base-lifecycle."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from behavioral_harness import tags

CHECK = "knowledge-base-lifecycle"
GROUP = "state-machine"
SERVICES = ["bedrock-agent"]

_EMBEDDING_MODEL = "amazon.titan-embed-text-v2:0"
_EMBEDDING_DIMS = 1024
_VECTOR_FIELD = "bedrock-knowledge-base-default-vector"
_TEXT_FIELD = "AMAZON_BEDROCK_TEXT_CHUNK"
_METADATA_FIELD = "AMAZON_BEDROCK_METADATA"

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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A KnowledgeBase on a real OpenSearch Serverless vector store transitions CREATING -> ACTIVE, and
    GetKnowledgeBase fails with ResourceNotFoundException after DeleteKnowledgeBase."""
    bedrock = ctx.client("bedrock-agent")
    role_name = ctx.unique_name("sim2real-bakb-role-")
    # Bedrock accesses the collection at CreateKnowledgeBase time as roleArn, not as us, so
    # the AOSS data access policy must name that role too -- not just our own caller identity.
    # The role is created first and its policy attached once the collection ARN exists.
    role_arn = _create_kb_role(ctx, role_name=role_name)
    collection = _create_aoss_vector_collection(ctx, extra_principal_arn=role_arn)
    _put_kb_role_policy(ctx, collection["arn"], role_name=role_name)
    _create_vector_index(ctx, collection["endpoint"], collection["name"])

    kb = _create_knowledge_base_with_role_propagation_retry(
        bedrock,
        name=ctx.unique_name("sim2real-kb-"),
        roleArn=role_arn,
        knowledgeBaseConfiguration={
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDING_MODEL}",
                "embeddingModelConfiguration": {
                    "bedrockEmbeddingModelConfiguration": {"dimensions": _EMBEDDING_DIMS}
                },
            },
        },
        storageConfiguration={
            "type": "OPENSEARCH_SERVERLESS",
            "opensearchServerlessConfiguration": {
                "collectionArn": collection["arn"],
                "vectorIndexName": collection["name"] + "-index",
                "fieldMapping": {
                    "vectorField": _VECTOR_FIELD,
                    "textField": _TEXT_FIELD,
                    "metadataField": _METADATA_FIELD,
                },
            },
        },
        tags={"sim2real": CHECK},
    )["knowledgeBase"]
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda: _teardown_knowledge_base(bedrock, kb_id))

    status = _poll_until(
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        timeout_s=120,
    )
    assert status == "ACTIVE", f"expected ACTIVE, got {status}"

    bedrock.delete_knowledge_base(knowledgeBaseId=kb_id)
    code, message = _error_eventually(lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id), timeout_s=60)
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code}"
    assert message == f"KnowledgeBase with id {kb_id} is not found.", message

    dead_delete_code, dead_delete_message = _error(lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id))
    assert dead_delete_code == "ResourceNotFoundException", (
        f"deleting an already-deleted knowledge base should still be ResourceNotFoundException, "
        f"got {dead_delete_code}"
    )
    assert dead_delete_message == f"KnowledgeBase with id {kb_id} is not found.", dead_delete_message


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=5.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last value={last!r}")


def _error(fn):
    """Return (Error.Code, Error.Message) of the ClientError fn raises; an unexpected success
    raises, so a target that accepts what AWS refuses fails loudly rather than as a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


def _error_eventually(fn, timeout_s=60.0, interval_s=5.0):
    """Like _error, but tolerates successes while a just-issued delete propagates; still
    succeeding after timeout_s raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _error(fn)
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _create_knowledge_base_with_role_propagation_retry(
    bedrock, timeout_s=_ACCESS_POLICY_PROPAGATION_S, interval_s=5.0, **kwargs
):
    """CreateKnowledgeBase validates roleArn's trust policy against IAM, which can
    lag a few seconds behind a just-created role/policy, and reads the vector index through
    Bedrock's own reader, which can trail the index's and the collection policies' visibility
    to the caller (_storage_not_ready). Retry the create itself on those specific transient signals instead of sleeping
    first and hoping; any other error is a real defect and must not be swallowed."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return bedrock.create_knowledge_base(**kwargs)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] == "ValidationException" and (
                "role" in message.lower() or _storage_not_ready(message)
            ):
                last_exc = exc
                time.sleep(interval_s)
                continue
            raise
    raise AssertionError(f"create_knowledge_base never succeeded (role propagation timeout): {last_exc}")


def _create_kb_role(ctx, role_name):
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
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=role_name)))
    return role_arn


def _put_kb_role_policy(ctx, collection_arn, role_name, bucket_arn=None):
    iam = ctx.client("iam")
    statements = [
        {
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel"],
            "Resource": f"arn:aws:bedrock:*::foundation-model/{_EMBEDDING_MODEL}",
        },
        {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": collection_arn},
    ]
    if bucket_arn:
        statements.append(
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            }
        )
    policy_doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role_name, PolicyName="kb-access", PolicyDocument=json.dumps(policy_doc))
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access")))


def _create_aoss_vector_collection(ctx, extra_principal_arn):
    aoss = ctx.client("opensearchserverless")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2realkb").lower().replace("_", "-")[:32].strip("-")
    caller_arn = sts.get_caller_identity()["Arn"]

    enc_policy = {
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}],
        "AWSOwnedKey": True,
    }
    aoss.create_security_policy(name=name, type="encryption", policy=json.dumps(enc_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_security_policy(name=name, type="encryption")))

    # The VPC endpoint admits the in-VPC runner; Bedrock reaches the collection as a source service.
    vpce_id = _private_vpc_endpoint(ctx)

    net_policy = [
        {
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
            "SourceServices": ["bedrock.amazonaws.com"],
        }
    ]
    aoss.create_security_policy(name=name, type="network", policy=json.dumps(net_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_security_policy(name=name, type="network")))

    access_policy = [
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{name}"], "Permission": ["aoss:*"]},
                {"ResourceType": "index", "Resource": [f"index/{name}/*"], "Permission": ["aoss:*"]},
            ],
            "Principal": [caller_arn, extra_principal_arn],
        }
    ]
    aoss.create_access_policy(name=name, type="data", policy=json.dumps(access_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_access_policy(name=name, type="data")))

    detail = aoss.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )["createCollectionDetail"]
    collection_id = detail["id"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_collection(id=collection_id)))

    final = _poll_until(
        lambda: aoss.batch_get_collection(ids=[collection_id])["collectionDetails"][0],
        lambda d: d["status"] in ("ACTIVE", "FAILED"),
        timeout_s=_COLLECTION_ACTIVE_TIMEOUT_S,
        interval_s=15,
    )
    if final["status"] != "ACTIVE":
        raise AssertionError("OpenSearch Serverless collection did not become ACTIVE")
    return {"arn": final["arn"], "endpoint": final["collectionEndpoint"], "name": name}


def _create_vector_index(ctx, endpoint, collection_name, dims=_EMBEDDING_DIMS):
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection

    # Sign the OpenSearch data-plane calls with the credentials of a ctx-built client, so the
    # index is created as the same identity the rest of the check runs as.
    creds = ctx.client("sts")._request_signer._credentials
    auth = AWSV4SignerAuth(creds, ctx.region, "aoss")
    # The collection endpoint at the target's scheme, host and port; the route headers name the
    # collection when the target serves it at its own endpoint.
    route_url, route_headers = ctx.endpoint_route(endpoint)
    route = urlsplit(route_url)
    secure = route.scheme == "https"
    verify = ctx.http_verify
    _wait_resolvable(route.hostname, route.port or (443 if secure else 80))
    client = OpenSearch(
        hosts=[{"host": route.hostname, "port": route.port or (443 if secure else 80)}],
        http_auth=auth,
        use_ssl=secure,
        verify_certs=verify is not False,
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=60,
    )
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                _VECTOR_FIELD: {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                _TEXT_FIELD: {"type": "text", "index": True},
                _METADATA_FIELD: {"type": "text", "index": False},
            }
        },
    }
    index_name = collection_name + "-index"
    _create_index_when_authorized(client, index_name, body)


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


#: Error codes meaning the resource a teardown deletes is already gone.
_GONE_CODES = frozenset({"ResourceNotFoundException", "NoSuchBucket", "NoSuchEntity"})


def _unless_gone(delete):
    """Run a teardown's delete; an already-gone resource is fine, any other failure raises."""
    from botocore.exceptions import ClientError

    try:
        delete()
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") not in _GONE_CODES:
            raise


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
