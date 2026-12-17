"""response-handler-params-are-not-validated-as-a-request."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-handler-params-are-not-validated-as-a-request"
GROUP = "data-plane"
SERVICES = ["appsync", "opensearch"]

ENGINE = "OpenSearch_2.19"
INDEX = "ledger"
DOMAIN_READY_S = 1800.0
DOMAIN_GONE_S = 1200.0

SDL = """schema { query: Query mutation: Mutation }
type Query { peek(id: ID!): String }
type Mutation {
  putText(id: ID!, marker: String!): String
  putBoolean(id: ID!, marker: String!): String
}
"""

# The two handlers differ only in the type of the refresh query value.
_PUT = r"""
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PUT',
    path: `/ledger/_doc/${ctx.args.id}`,
    params: {
      headers: { 'Content-Type': 'application/json' },
      queryString: { refresh: REFRESH },
      body: { marker: ctx.args.marker },
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.result;
}
"""
TEXT_CODE = _PUT.replace("REFRESH", "'true'")
BOOLEAN_CODE = _PUT.replace("REFRESH", "true")
# The response handler returns a params object holding non-text values with the stored source.
PEEK_CODE = r"""
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GET', path: `/ledger/_doc/${ctx.args.id}` };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return JSON.stringify({
    params: { headers: { 'X-Opaque-Id': 7 }, queryString: { refresh: true } },
    source: ctx.result._source,
  });
}
"""
JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signing_creds(ctx) -> Credentials:
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID"), "ctx.subprocess_env() exposes no signing credentials"
    return Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )


def _send(ctx, method: str, url: str, signing_name: str, body: bytes | None = None):
    """A SigV4-signed HTTP call; any status is returned as ``(status, text)``."""
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = AWSRequest(method=method, url=url, data=body, headers=headers)
    SigV4Auth(_signing_creds(ctx), signing_name, ctx.region).add_auth(req)
    routed, route_headers = ctx.endpoint_route(url)
    http_req = urllib.request.Request(
        routed, data=body, method=method, headers={**dict(req.headers), **route_headers}
    )
    try:
        with urllib.request.urlopen(http_req, timeout=30) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _mutate(ctx, url: str, field: str, doc_id: str, marker: str) -> dict:
    query = f"mutation M($i: ID!, $m: String!) {{ {field}(id: $i, marker: $m) }}"
    payload = json.dumps({"query": query, "variables": {"i": doc_id, "m": marker}}).encode()
    status, text = _send(ctx, "POST", url, "appsync", payload)
    assert status == 200, f"the GraphQL endpoint answered HTTP {status}: {text[:300]!r}"
    return json.loads(text)


def _gql_query(ctx, url: str, doc_id: str) -> dict:
    query = "query P($i: ID!) { peek(id: $i) }"
    payload = json.dumps({"query": query, "variables": {"i": doc_id}}).encode()
    status, text = _send(ctx, "POST", url, "appsync", payload)
    assert status == 200, f"the GraphQL endpoint answered HTTP {status}: {text[:300]!r}"
    return json.loads(text)


def _read_doc(ctx, endpoint: str, doc_id: str):
    return _send(ctx, "GET", ctx.endpoint_url(endpoint) + f"/{INDEX}/_doc/{doc_id}", "es")


def _domain_endpoint(osc, name: str) -> str:
    """Poll DescribeDomain until the domain has an endpoint and no change in progress."""
    deadline = time.monotonic() + DOMAIN_READY_S
    throttled = 0
    delay = 2.0
    status: dict = {}
    while time.monotonic() < deadline:
        try:
            status = osc.describe_domain(DomainName=name)["DomainStatus"]
        except ClientError as exc:
            throttled += 1
            if exc.response["Error"]["Code"] != "ThrottlingException" or throttled > 10:
                raise
        if status.get("Endpoint") and status.get("Processing") is False:
            return "https://" + status["Endpoint"]
        # A domain provisions for many minutes: back off so the poll stays a few dozen reads.
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(
        f"domain never became ready in {DOMAIN_READY_S}s: Processing={status.get('Processing')!r}"
    )


def _delete_domain(osc, name: str) -> None:
    """Delete the domain and poll until DescribeDomain no longer finds it."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + DOMAIN_GONE_S
    delay = 2.0
    while time.monotonic() < deadline:
        try:
            osc.describe_domain(DomainName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            if exc.response["Error"]["Code"] != "ThrottlingException":
                raise
        # A domain delete takes minutes: back off so the poll stays a few dozen reads.
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(f"domain still listed {DOMAIN_GONE_S}s after DeleteDomain")


def _stack(ctx):
    """A one-node domain and an IAM-authorized GraphQL API whose resolvers write to it."""
    iam = ctx.client("iam")
    osc = ctx.client("opensearch")
    sync = ctx.client("appsync")

    domain = ctx.unique_name("sim2real-xsvc-")[:28].rstrip("-")
    domain_arn = f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{domain}"
    role = ctx.unique_name("sim2real-xsvc-rhrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "appsync.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="domain-writes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["es:ESHttpGet", "es:ESHttpPut"],
                           "Resource": f"{domain_arn}/*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="domain-writes"), "NoSuchEntity"
    ))

    # Only principals of this account, through their own IAM permissions, reach the domain.
    access = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": "es:ESHttp*", "Resource": f"{domain_arn}/*"}],
    }
    ctx.on_cleanup(lambda: _delete_domain(osc, domain))
    osc.create_domain(
        DomainName=domain, EngineVersion=ENGINE,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        AccessPolicies=json.dumps(access),
        DomainEndpointOptions={"EnforceHTTPS": True},
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    endpoint = _domain_endpoint(osc, domain)

    api = sync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-rh-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    # Deleting the API removes its data source and resolvers with it.
    ctx.on_cleanup(_teardown(lambda: sync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    sync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    state = ""
    schema_deadline = time.monotonic() + 120
    while time.monotonic() < schema_deadline:
        state = sync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        time.sleep(1)
    assert state in ("SUCCESS", "ACTIVE"), f"schema creation ended {state!r}, expected SUCCESS"

    source = "domain_" + api_id
    sync.create_data_source(
        apiId=api_id, name=source, type="AMAZON_OPENSEARCH_SERVICE", serviceRoleArn=role_arn,
        openSearchServiceConfig={"endpoint": endpoint, "awsRegion": ctx.region},
    )
    for field, code in (("putText", TEXT_CODE), ("putBoolean", BOOLEAN_CODE)):
        sync.create_resolver(
            apiId=api_id, typeName="Mutation", fieldName=field, kind="UNIT",
            dataSourceName=source, runtime=JS, code=code,
        )
    sync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="peek", kind="UNIT",
        dataSourceName=source, runtime=JS, code=PEEK_CODE,
    )
    return endpoint, ctx.endpoint_url(api["uris"]["GRAPHQL"])


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """params is read only from an OpenSearch resolver's request handler: non-text values refused
    there pass unchanged when a response handler returns them beside the document it read.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-elasticsearch-js.html
    """
    endpoint, url = _stack(ctx)

    text_id = ctx.unique_name("text-")
    text_marker = ctx.unique_name("m-")
    # The resolver's role can take a few seconds to become usable at the domain.
    answer: dict = {}
    for attempt in range(10):
        answer = _mutate(ctx, url, "putText", text_id, text_marker)
        if not answer.get("errors"):
            break
        time.sleep(min(2 ** attempt, 20))
    assert not answer.get("errors"), f"the text-valued request was refused: {answer!r}"
    assert answer["data"]["putText"] == "created", (
        f"the text-valued write answered {answer['data']!r}, expected result 'created'"
    )
    status, text = _read_doc(ctx, endpoint, text_id)
    assert status == 200, f"the domain answered HTTP {status} for the written document: {text!r}"
    source = json.loads(text)["_source"]
    assert source == {"marker": text_marker}, (
        f"the domain holds {source!r}, expected the resolver's body with the check's marker"
    )

    bool_id = ctx.unique_name("bool-")
    refused = _mutate(ctx, url, "putBoolean", bool_id, ctx.unique_name("m-"))
    assert refused["data"] == {"putBoolean": None}, (
        f"the boolean-valued field resolved to {refused['data']!r}, expected null"
    )
    errors = refused.get("errors") or []
    assert len(errors) == 1, f"expected exactly one error, got {errors!r}"
    got = (errors[0]["errorType"], errors[0]["message"])
    assert got == ("Code", "Value for field '$[params][queryString][refresh]' must be text."), (
        f"the boolean query value was answered with {got!r}"
    )
    status, text = _read_doc(ctx, endpoint, bool_id)
    assert status == 404 and json.loads(text)["found"] is False, (
        f"the refused request still reached the domain: HTTP {status} {text[:300]!r}"
    )

    peek = _gql_query(ctx, url, text_id)
    assert not peek.get("errors"), f"the response handler's params object was refused: {peek!r}"
    returned = json.loads(peek["data"]["peek"])
    expected = {
        "params": {"headers": {"X-Opaque-Id": 7}, "queryString": {"refresh": True}},
        "source": {"marker": text_marker},
    }
    assert returned == expected, (
        f"the response handler's value resolved to {returned!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
