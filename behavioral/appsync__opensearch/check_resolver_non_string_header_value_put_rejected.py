"""resolver-non-string-header-value-put-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-non-string-header-value-put-rejected"
GROUP = "opensearch-resolver"
SERVICES = ["appsync", "opensearch"]

ENGINE = "OpenSearch_2.19"
INDEX = "shelf"

SCHEMA = """schema { query: Query mutation: Mutation }
type Query {
  titles(ids: [ID!]!): [String]
}
type Mutation {
  store(id: ID!, title: String!): String
  storeVariant(id: ID!, title: String!): String
}
"""

# One resolver per mutation; the variant differs from the control in one params member.
WRITE_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'PUT',
    path: '/__INDEX__/_doc/' + ctx.args.id,
    params: {
      headers: __HEADERS__,
      queryString: { refresh: 'true' },
      body: __BODY__,
    },
  };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.result;
}
"""

SEARCH_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    operation: 'GET',
    path: '/__INDEX__/_search',
    params: {
      headers: { 'Content-Type': 'application/json' },
      body: { size: 10, query: { ids: { values: ctx.args.ids } } },
    },
  };
}
export function response(ctx) {
  if (ctx.error) {
    util.error(ctx.error.message, ctx.error.type);
  }
  return ctx.result.hits.hits.map((h) => h._source.title);
}
"""

JS_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

GOOD_HEADERS = "{ 'Content-Type': 'application/json', 'X-Opaque-Id': '7' }"
GOOD_BODY = "{ title: ctx.args.title }"
VARIANT_HEADERS = "{ 'Content-Type': 'application/json', 'X-Opaque-Id': 7 }"
VARIANT_BODY = GOOD_BODY


def _write(headers: str, body: str) -> str:
    return WRITE_CODE.replace("__HEADERS__", headers).replace("__BODY__", body)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, want_s: float) -> float:
    left = ctx.time_left()
    budget_s = want_s if left is None else max(5.0, min(want_s, left - 120.0))
    return time.monotonic() + budget_s


def _domain_endpoint(ctx, osc, name: str) -> str:
    """Poll the domain until it has finished processing and publishes an endpoint."""
    stop = _deadline(ctx, 1500.0)
    last = None
    pause = 2.0
    while True:
        last = osc.describe_domain(DomainName=name)["DomainStatus"]
        if last.get("Processing") is False and last.get("Endpoint"):
            return last["Endpoint"]
        if time.monotonic() > stop:
            raise AssertionError(
                f"domain never became ready: Processing={last.get('Processing')!r}, "
                f"endpoint present={bool(last.get('Endpoint'))}"
            )
        # DescribeDomain has a low request rate; back off between reads.
        time.sleep(pause)
        pause = min(20.0, pause * 1.5)


def _gql(ctx, url: str, key: str, document: str, variables: dict) -> dict:
    resp = requests.post(
        url,
        data=json.dumps({"query": document, "variables": variables}),
        headers={"Content-Type": "application/json", "x-api-key": key},
        timeout=60,
        verify=ctx.http_verify,
    )
    assert resp.status_code == 200, f"GraphQL answered HTTP {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _store_until_created(ctx, url, key, doc_id, title) -> dict:
    """The first write retries while the role and the domain's authorizer settle."""
    body = None
    for attempt in range(10):
        body = _gql(
            ctx,
            url,
            key,
            "mutation($id: ID!, $t: String!) { store(id: $id, title: $t) }",
            {"id": doc_id, "t": title},
        )
        if not body.get("errors"):
            return body
        time.sleep(min(30, 2 * 2**attempt))
    raise AssertionError(f"the control write never succeeded; last answer {body!r}")


def _titles(ctx, url, key, ids) -> dict:
    return _gql(
        ctx, url, key, "query($ids: [ID!]!) { titles(ids: $ids) }", {"ids": ids}
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An OpenSearch resolver whose request carries a header with a numeric value is refused and
    indexes nothing, while the same write with that value as a string indexes the document.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-elasticsearch.html
    """
    iam = ctx.client("iam")
    osc = ctx.client("opensearch")
    appsync = ctx.client("appsync")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    domain = ctx.unique_name("sim2real-hv-")
    domain_arn = f"arn:{partition}:es:{ctx.region}:{ctx.account}:domain/{domain}"

    role_name = ctx.unique_name("sim2real-xsvc-osds-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "appsync.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(
        _teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity")
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="domain-http",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["es:ESHttpGet", "es:ESHttpPut", "es:ESHttpPost"],
                        "Resource": f"{domain_arn}/*",
                    }
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="domain-http"),
            "NoSuchEntity",
        )
    )

    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "es:ESHttp*",
                "Resource": f"{domain_arn}/*",
            }
        ],
    }
    osc.create_domain(
        DomainName=domain,
        EngineVersion=ENGINE,
        ClusterConfig={
            "InstanceType": "t3.small.search",
            "InstanceCount": 1,
            "DedicatedMasterEnabled": False,
            "ZoneAwarenessEnabled": False,
        },
        EBSOptions={"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
        AccessPolicies=json.dumps(access),
        DomainEndpointOptions={"EnforceHTTPS": True},
        TagList=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda d=domain: osc.delete_domain(DomainName=d), "ResourceNotFoundException")
    )
    host = _domain_endpoint(ctx, osc, domain)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-osres-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    stop = _deadline(ctx, 180.0)
    while True:
        built = appsync.get_schema_creation_status(apiId=api_id)
        if built["status"] not in ("PROCESSING", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < stop, f"schema creation still {built!r}"
        time.sleep(2)
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"

    appsync.create_data_source(
        apiId=api_id,
        name="shelf_domain",
        type="AMAZON_OPENSEARCH_SERVICE",
        serviceRoleArn=role_arn,
        openSearchServiceConfig={"endpoint": "https://" + host, "awsRegion": ctx.region},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="shelf_domain"),
            "NotFoundException",
        )
    )
    resolvers = (
        ("Mutation", "store", _write(GOOD_HEADERS, GOOD_BODY)),
        ("Mutation", "storeVariant", _write(VARIANT_HEADERS, VARIANT_BODY)),
        ("Query", "titles", SEARCH_CODE),
    )
    for type_name, field, code in resolvers:
        appsync.create_resolver(
            apiId=api_id,
            typeName=type_name,
            fieldName=field,
            dataSourceName="shelf_domain",
            runtime=JS_RUNTIME,
            code=code.replace("__INDEX__", INDEX),
        )
        ctx.on_cleanup(
            _teardown(
                lambda t=type_name, f=field: appsync.delete_resolver(
                    apiId=api_id, typeName=t, fieldName=f
                ),
                "NotFoundException",
            )
        )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda k=key: appsync.delete_api_key(apiId=api_id, id=k), "NotFoundException")
    )

    kept, refused = ctx.unique_name("kept-"), ctx.unique_name("refused-")
    body = _store_until_created(ctx, url, key, kept, "first edition")
    assert body == {"data": {"store": "created"}}, f"the string-header write answered {body!r}"
    seen = _titles(ctx, url, key, [kept])
    assert seen == {"data": {"titles": ["first edition"]}}, f"the control search read {seen!r}"

    bad = _gql(
        ctx,
        url,
        key,
        "mutation($id: ID!, $t: String!) { storeVariant(id: $id, title: $t) }",
        {"id": refused, "t": "second edition"},
    )
    assert bad.get("data") == {"storeVariant": None}, f"the numeric-header write answered {bad!r}"
    errors = bad.get("errors") or []
    assert len(errors) == 1, f"the numeric-header write carried {len(errors)} error(s): {bad!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"))
    want = ("Code", "Value for field '$[params][headers][X-Opaque-Id]' must be text.")
    assert got == want, f"the numeric-header write was refused with {got!r}"

    absent = _titles(ctx, url, key, [refused])
    assert absent == {"data": {"titles": []}}, f"the refused write left {absent!r}"

    again = _gql(
        ctx,
        url,
        key,
        "mutation($id: ID!, $t: String!) { store(id: $id, title: $t) }",
        {"id": refused, "t": "second edition"},
    )
    assert again == {"data": {"store": "created"}}, f"the string-header retry answered {again!r}"
    both = _titles(ctx, url, key, [kept, refused])
    got_titles = sorted((both.get("data") or {}).get("titles") or [])
    assert got_titles == ["first edition", "second edition"], (
        f"after the retry the search read {both!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
