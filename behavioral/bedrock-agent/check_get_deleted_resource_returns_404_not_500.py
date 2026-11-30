"""get-deleted-resource-returns-404-not-500."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-deleted-resource-returns-404-not-500"
GROUP = "error-semantics"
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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """A deleted knowledge base answers GetKnowledgeBase and a second delete with ResourceNotFoundException and its
    exact not-found message (not a transient 500), and leaves ListKnowledgeBases, while a second knowledge base
    stays listed and ACTIVE (positive control)."""
    bedrock = ctx.client("bedrock-agent")

    cleanup_by: list[float] = []
    vpce_id = _private_vpc_endpoint(ctx, cleanup_by)
    kb_id_a = _create_active_kb(ctx, bedrock, tag="a", vpce_id=vpce_id, cleanup_by=cleanup_by)
    kb_id_b = _create_active_kb(ctx, bedrock, tag="b", vpce_id=vpce_id, cleanup_by=cleanup_by)
    # Registered last, so it runs first: every teardown of the run shares one deadline from here.
    ctx.on_cleanup(lambda: _cleanup_deadline(cleanup_by))

    bedrock.delete_knowledge_base(knowledgeBaseId=kb_id_a)
    code, message = _error_eventually(lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id_a), timeout_s=90)
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code}"
    assert message == f"KnowledgeBase with id {kb_id_a} is not found.", message

    # The dead id is not just unreadable -- a mutation against it fails the same way, not with
    # a transient 500 (double-delete is the one mutation guaranteed safe to attempt here).
    delete_code, delete_message = _error(lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id_a))
    assert delete_code == "ResourceNotFoundException", (
        f"expected ResourceNotFoundException on double-delete, got {delete_code}"
    )
    assert delete_message == f"KnowledgeBase with id {kb_id_a} is not found.", delete_message

    # The deleted KB is gone from ListKnowledgeBases...
    all_ids = _list_all_kb_ids(bedrock)
    assert kb_id_a not in all_ids, f"deleted KB {kb_id_a} still present in ListKnowledgeBases"

    # ...while the sibling KB (positive control) is still listed and gettable.
    assert kb_id_b in all_ids, f"sibling KB {kb_id_b} unexpectedly absent from ListKnowledgeBases"
    still_active = bedrock.get_knowledge_base(knowledgeBaseId=kb_id_b)["knowledgeBase"]
    assert still_active["knowledgeBaseId"] == kb_id_b, (
        f"expected sibling knowledgeBaseId {kb_id_b}, got {still_active['knowledgeBaseId']}"
    )
    assert still_active["status"] == "ACTIVE", f"expected sibling status ACTIVE, got {still_active['status']}"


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


def _list_all_kb_ids(bedrock):
    ids = []
    token = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = bedrock.list_knowledge_bases(**kwargs)
        ids.extend(s["knowledgeBaseId"] for s in page.get("knowledgeBaseSummaries", []))
        token = page.get("nextToken")
        if not token:
            return ids


def _create_active_kb(ctx, bedrock, tag, vpce_id, cleanup_by):
    # Bedrock reads and writes the collection as the KB role, so the collection's one data access
    # policy names that role's returned ARN next to the caller. The role is created first, so the
    # policy exists before the collection and its propagation runs while the collection is CREATING.
    role_name = ctx.unique_name("sim2real-bakb-role-")
    role_arn = _create_kb_role(ctx, role_name)
    collection = _create_aoss_vector_collection(ctx, tag, role_arn, vpce_id)
    _put_kb_role_policy(ctx, collection["arn"], role_name)
    _wait_vpc_endpoint_active(ctx, vpce_id)
    _create_vector_index(ctx, collection["endpoint"], collection["name"])

    kb = _create_knowledge_base_with_retry(
        bedrock,
        name=ctx.unique_name(f"sim2real-kb-{tag}-"),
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
        tags={"sim2real:managed": "true"},
    )
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda: _teardown_knowledge_base(bedrock, kb_id, _cleanup_deadline(cleanup_by)))

    status = _poll_until(
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        timeout_s=120,
    )
    assert status == "ACTIVE", f"expected ACTIVE, got {status}"
    return kb_id


def _create_knowledge_base_with_retry(bedrock, timeout_s=_ACCESS_POLICY_PROPAGATION_S, interval_s=10.0, **kwargs):
    # Two known-transient rejections, both eventual-consistency lag rather than a real defect:
    # IAM role/policy attachment not yet visible to Bedrock ("role"/"assume" in the message), and
    # the just-created OpenSearch Serverless vector index not yet visible to Bedrock's own
    # dependency check ("no such index"), or a just-created network or data access policy not yet
    # enforced for Bedrock's reader (_storage_not_ready). Any other rejection (bad config, unsupported model,
    # ...) is permanent and must fail fast rather than spend the retry budget restating it.
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return bedrock.create_knowledge_base(**kwargs)["knowledgeBase"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "").lower()
            transient = any(s in message for s in ("role", "assume")) or _storage_not_ready(message)
            if not transient:
                raise
            last_exc = exc
            time.sleep(interval_s)
    raise AssertionError(f"create_knowledge_base did not succeed within {timeout_s}s: {last_exc}")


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
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=role_name)))
    return role_arn


def _put_kb_role_policy(ctx, collection_arn, role_name):
    iam = ctx.client("iam")
    statements = [
        {
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel"],
            "Resource": f"arn:aws:bedrock:*::foundation-model/{_EMBEDDING_MODEL}",
        },
        {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": collection_arn},
    ]
    policy_doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role_name, PolicyName="kb-access", PolicyDocument=json.dumps(policy_doc))
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access")))


def _create_aoss_vector_collection(ctx, tag, role_arn, vpce_id):
    aoss = ctx.client("opensearchserverless")
    sts = ctx.client("sts")
    name = ctx.unique_name(f"sim2real{tag}kb").lower().replace("_", "-")[:32].strip("-")
    caller_arn = _policy_principal(ctx, sts.get_caller_identity()["Arn"])

    enc_policy = {
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}],
        "AWSOwnedKey": True,
    }
    aoss.create_security_policy(name=name, type="encryption", policy=json.dumps(enc_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_security_policy(name=name, type="encryption")))

    # Private: the runner reaches the collection through the check's VPC endpoint, Bedrock as a source service.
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
    _create_aoss_data_access_policy(ctx, name, caller_arn, role_arn)

    detail = aoss.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real:managed", "value": "true"}]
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


def _create_aoss_data_access_policy(ctx, name, caller_arn, role_arn):
    aoss = ctx.client("opensearchserverless")
    access_policy = [
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{name}"], "Permission": ["aoss:*"]},
                {"ResourceType": "index", "Resource": [f"index/{name}/*"], "Permission": ["aoss:*"]},
            ],
            "Principal": [caller_arn, role_arn],
        }
    ]
    aoss.create_access_policy(name=name, type="data", policy=json.dumps(access_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_access_policy(name=name, type="data")))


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
    returns while it propagates (or the connection the VPC endpoint drops until then), then poll
    HEAD /<index> until the acknowledged index is visible."""
    from opensearchpy.exceptions import AuthenticationException, AuthorizationException
    from opensearchpy.exceptions import ConnectionError as DroppedConnection

    not_yet_enforced = (AuthenticationException, AuthorizationException, DroppedConnection)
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


# A data source's delete and a knowledge base's delete both finish asynchronously (DELETING).
# Under a data source's DELETE data deletion policy, the default, Bedrock removes the data
# source's vectors from the collection as the KB role before the data source is gone, so the
# collection, its policies and the role's access must outlive both deletes.
def _teardown_knowledge_base(bedrock, kb_id, deadline):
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
            deadline,
        )
    _delete_until_gone(
        f"knowledge base {kb_id}",
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id),
        deadline,
    )


def _delete_until_gone(what, get, delete, deadline):
    """Delete the resource unless it is already DELETING, then poll ``get`` every 2 s until it is
    not-found, to the run's cleanup deadline. DELETE_UNSUCCESSFUL raises with the resource's
    failureReasons, as does any other error."""
    from botocore.exceptions import ClientError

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
            raise RuntimeError(f"{what} is still {status} at the cleanup deadline")
        time.sleep(2)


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


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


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


def _private_vpc_endpoint(ctx, cleanup_by: list[float]) -> str:
    """An OpenSearch Serverless VPC endpoint in the run's private subnets whose security group
    admits only the in-VPC runner on 443; the collections' network policies admit only it."""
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
