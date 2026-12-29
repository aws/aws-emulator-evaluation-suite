"""resolver-role-without-put-grant-write-denied."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-role-without-put-grant-write-denied"
GROUP = "permissions"
SERVICES = ["appsync", "opensearch"]

ENGINE_VERSION = "OpenSearch_2.19"
NOTES_INDEX = "notes"
READY_BUDGET_S = 1800.0
GONE_BUDGET_S = 1200.0
GET_POLICY = "notes-get"
PUT_POLICY = "notes-put"

GRAPHQL_SCHEMA = """schema { query: Query mutation: Mutation }
type Query { readNote(id: ID!): String }
type Mutation { writeNote(id: ID!, text: String!): String }
"""

READ_HANDLER = r"""
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { operation: 'GET', path: `/notes/_doc/${ctx.args.id}` };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result._source.text;
}
"""

WRITE_HANDLER = r"""
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PUT',
    path: `/notes/_doc/${ctx.args.id}`,
    params: {
      headers: { 'Content-Type': 'application/json' },
      queryString: { refresh: 'true' },
      body: { text: ctx.args.text },
    },
  };
}
export function response(ctx) {
  if (ctx.error) { util.error(ctx.error.message, ctx.error.type); }
  return ctx.result.result;
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed(ctx, method: str, url: str, service: str, payload: dict | None = None):
    """Send a SigV4-signed request with the run's credentials; return (status, body text)."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    request = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, service, ctx.region).add_auth(request)
    outgoing = urllib.request.Request(url, data=data, method=method, headers=dict(request.headers))
    try:
        with urllib.request.urlopen(
            outgoing, timeout=30, context=_ssl_context(ctx.http_verify)
        ) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _graphql(ctx, api_url: str, query: str, variables: dict) -> dict:
    status, text = _signed(
        ctx, "POST", api_url, "appsync", {"query": query, "variables": variables}
    )
    assert status == 200, f"GraphQL endpoint answered HTTP {status}: {text[:300]!r}"
    return json.loads(text)


def _write(ctx, api_url: str, doc_id: str, text: str) -> dict:
    return _graphql(
        ctx, api_url,
        "mutation W($i: ID!, $t: String!) { writeNote(id: $i, text: $t) }",
        {"i": doc_id, "t": text},
    )


def _refusal(answer: dict):
    """The (errorType, message) of a single field error, or None when the field resolved."""
    errors = answer.get("errors") or []
    if not errors:
        return None
    assert len(errors) == 1, f"expected one field error, got {errors!r}"
    return errors[0].get("errorType"), errors[0].get("message")


def _wait_for_endpoint(osc, name: str, ctx) -> str:
    """Poll DescribeDomain until it publishes an endpoint with no change in progress."""
    left = ctx.time_left()
    budget = READY_BUDGET_S if left is None else max(5.0, min(READY_BUDGET_S, left - 600.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    seen: dict = {}
    while time.monotonic() < deadline:
        seen = osc.describe_domain(DomainName=name)["DomainStatus"]
        if seen.get("Endpoint") and seen.get("Processing") is False:
            return seen["Endpoint"]
        # Provisioning takes minutes, so the poll backs off to keep the read count low.
        time.sleep(pause)
        pause = min(pause * 1.6, 25.0)
    raise AssertionError(
        f"domain had no ready endpoint after {budget:.0f}s: "
        f"Endpoint={seen.get('Endpoint')!r} Processing={seen.get('Processing')!r}"
    )


def _remove_domain(osc, name: str) -> None:
    """Delete the domain, then poll until DescribeDomain answers ResourceNotFoundException."""
    try:
        osc.delete_domain(DomainName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + GONE_BUDGET_S
    pause = 2.0
    while time.monotonic() < deadline:
        try:
            osc.describe_domain(DomainName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.6, 25.0)
    raise AssertionError(f"domain {name!r} still described {GONE_BUDGET_S:.0f}s after delete")


def _http_actions_policy(domain_arn: str, *actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions),
                       "Resource": f"{domain_arn}/*"}],
    })


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A resolver whose data source role holds es:ESHttpGet but not es:ESHttpPut reads through the
    domain yet has its write refused as a field error with nothing indexed, until Put is granted.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/tutorial-elasticsearch-resolvers-js.html
    Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/ac.html
    """
    iam = ctx.client("iam")
    osc = ctx.client("opensearch")
    appsync = ctx.client("appsync")

    domain = ctx.unique_name("sim2real-xsvc-")[:28].rstrip("-")
    domain_arn = f"arn:aws:es:{ctx.region}:{ctx.account}:domain/{domain}"

    role_name = ctx.unique_name("sim2real-xsvc-notes-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "appsync.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role_name, PolicyName=GET_POLICY,
        PolicyDocument=_http_actions_policy(domain_arn, "es:ESHttpGet"),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=GET_POLICY), "NoSuchEntity"
    ))
    # Registered before the grant exists, so LIFO removes it before the role.
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=PUT_POLICY), "NoSuchEntity"
    ))

    # The domain trusts this account only; each principal's own IAM policy decides what it may send.
    ctx.on_cleanup(lambda: _remove_domain(osc, domain))
    osc.create_domain(
        DomainName=domain,
        EngineVersion=ENGINE_VERSION,
        ClusterConfig={"InstanceType": "t3.small.search", "InstanceCount": 1,
                       "DedicatedMasterEnabled": False, "ZoneAwarenessEnabled": False},
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        AccessPolicies=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                           "Action": "es:ESHttp*", "Resource": f"{domain_arn}/*"}],
        }),
        DomainEndpointOptions={"EnforceHTTPS": True},
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    domain_host = _wait_for_endpoint(osc, domain, ctx)
    assert re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?", domain_host), (
        f"DescribeDomain published Endpoint {domain_host!r}, expected a hostname"
    )
    domain_url = ctx.endpoint_url(domain_host)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-notes-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    # The API's data source and resolvers are deleted with it.
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{26}", api_id), f"CreateGraphqlApi returned apiId {api_id!r}"
    graphql_uri = api["uris"]["GRAPHQL"]
    assert re.fullmatch(r"https://[^\s/]+/graphql", graphql_uri), (
        f"CreateGraphqlApi returned GRAPHQL uri {graphql_uri!r}, expected an https URL"
    )
    appsync.start_schema_creation(apiId=api_id, definition=GRAPHQL_SCHEMA.encode())
    schema_state = ""
    for _ in range(25):
        schema_state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if schema_state in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        time.sleep(2)
    assert schema_state in ("SUCCESS", "ACTIVE"), f"schema creation ended {schema_state!r}"
    appsync.create_data_source(
        apiId=api_id, name="notes_domain", type="AMAZON_OPENSEARCH_SERVICE",
        serviceRoleArn=role_arn,
        openSearchServiceConfig={"endpoint": domain_url, "awsRegion": ctx.region},
    )
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    appsync.create_resolver(apiId=api_id, typeName="Query", fieldName="readNote", kind="UNIT",
                            dataSourceName="notes_domain", runtime=runtime, code=READ_HANDLER)
    appsync.create_resolver(apiId=api_id, typeName="Mutation", fieldName="writeNote",
                            kind="UNIT", dataSourceName="notes_domain", runtime=runtime,
                            code=WRITE_HANDLER)
    api_url = ctx.endpoint_url(graphql_uri)

    # The check itself seeds one document, so the role's read grant has something to serve.
    seed_id, seed_text = ctx.unique_name("seed-"), ctx.unique_name("t-")
    status, body = _signed(
        ctx, "PUT", f"{domain_url}/{NOTES_INDEX}/_doc/{seed_id}?refresh=true", "es",
        {"text": seed_text},
    )
    assert status == 201, f"seeding the domain answered HTTP {status}: {body[:300]!r}"

    # Positive control: the Get grant reaches the domain once the new role has propagated.
    read: dict = {}
    for attempt in range(10):
        read = _graphql(ctx, api_url, "query R($i: ID!) { readNote(id: $i) }", {"i": seed_id})
        if not read.get("errors"):
            break
        time.sleep(min(2 ** attempt, 20))
    assert not read.get("errors"), f"the read through the Get-only role was refused: {read!r}"
    assert read["data"]["readNote"] == seed_text, (
        f"readNote returned {read['data']!r}, expected the seeded text"
    )

    denied_id, denied_text = ctx.unique_name("denied-"), ctx.unique_name("t-")
    answer = _write(ctx, api_url, denied_id, denied_text)
    assert answer.get("data") == {"writeNote": None}, (
        f"the write without a Put grant resolved to {answer.get('data')!r}, expected null"
    )
    refused = _refusal(answer)
    assert refused == (
        "OpenSearch:UserIllegalArgumentException",
        "OpenSearch responded with an error: Forbidden",
    ), f"the write without a Put grant was answered with {refused!r}"
    status, body = _signed(ctx, "GET", f"{domain_url}/{NOTES_INDEX}/_doc/{denied_id}", "es")
    assert status == 404 and json.loads(body).get("found") is False, (
        f"the refused write still reached the domain: HTTP {status} {body[:300]!r}"
    )

    # Restore: grant Put, then the identical write is applied once the grant propagates.
    iam.put_role_policy(
        RoleName=role_name, PolicyName=PUT_POLICY,
        PolicyDocument=_http_actions_policy(domain_arn, "es:ESHttpPut"),
    )
    granted: dict = {}
    for attempt in range(10):
        granted = _write(ctx, api_url, denied_id, denied_text)
        still = _refusal(granted)
        if still is None:
            break
        assert still == refused, f"while the grant propagated the write was answered {still!r}"
        time.sleep(min(2 ** attempt, 20))
    assert not granted.get("errors"), f"the write was still refused after the Put grant: {granted!r}"
    assert granted["data"]["writeNote"] == "created", (
        f"the granted write answered {granted['data']!r}, expected result 'created'"
    )
    status, body = _signed(ctx, "GET", f"{domain_url}/{NOTES_INDEX}/_doc/{denied_id}", "es")
    assert status == 200, f"the granted write is not readable at the domain: HTTP {status}"
    stored = json.loads(body)["_source"]
    assert stored == {"text": denied_text}, (
        f"the domain holds {stored!r} for the granted write, expected the resolver's body"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
