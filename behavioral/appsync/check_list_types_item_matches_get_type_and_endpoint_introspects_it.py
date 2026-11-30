"""list-types-item-matches-get-type-and-endpoint-introspects-it."""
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

CHECK = "list-types-item-matches-get-type-and-endpoint-introspects-it"
GROUP = "types"
SERVICES = ["appsync"]

_BASE_SDL = "type Query { ping: String }"

_GADGET_SDL = 'type Gadget { serial: ID! label: String weightGrams: Int }'

_INTROSPECT = '{ __type(name: "Gadget") { name kind fields { name type { name kind } } } }'


def _quiet_if_gone(undo, *gone_codes):
    """Cleanup callable for ``undo``; returns only on the given not-found codes."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _ask(ctx, url, query):
    """One SigV4-signed GraphQL POST to ``url``; returns (status, decoded body)."""
    env = ctx.subprocess_env()
    akid = env.get("AWS_ACCESS_KEY_ID")
    assert akid, "ctx.subprocess_env() carries no access key for signing the GraphQL request"
    creds = Credentials(akid, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    raw = json.dumps({"query": query}).encode()
    dial = ctx.endpoint_url(url)
    to_sign = AWSRequest(method="POST", url=dial, data=raw,
                         headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(to_sign)
    req = urllib.request.Request(dial, data=raw, method="POST", headers=dict(to_sign.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _types_by_name(appsync, api_id):
    """ListTypes (SDL) across every page, keyed by type name."""
    seen = {}
    for page in appsync.get_paginator("list_types").paginate(apiId=api_id, format="SDL"):
        seen.update({t["name"]: t for t in page["types"]})
    return seen


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A type added with CreateType is served by the GraphQL endpoint's introspection with its
    fields, and its ListTypes entry equals GetType member for member.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-typelist-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_quiet_if_gone(lambda: appsync.delete_graphql_api(apiId=api_id),
                                  "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_BASE_SDL.encode())
    for attempt in range(20):
        status = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if status in ("SUCCESS", "FAILED"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert status == "SUCCESS", f"the base schema ended as {status!r}"

    created = appsync.create_type(apiId=api_id, definition=_GADGET_SDL, format="SDL")["type"]
    assert created["name"] == "Gadget", f"CreateType named the type {created.get('name')!r}"

    answer = None
    for attempt in range(8):
        answer = _ask(ctx, api["uris"]["GRAPHQL"], _INTROSPECT)
        assert answer[0] < 500, f"the GraphQL endpoint answered a server error: {answer!r}"
        if answer[0] == 200 and (answer[1].get("data") or {}).get("__type"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert answer[0] == 200 and "errors" not in answer[1], f"introspection answered {answer!r}"
    served = answer[1]["data"]["__type"]
    fields = {f["name"]: (f["type"]["kind"], f["type"]["name"]) for f in served["fields"]}
    assert (served["name"], served["kind"]) == ("Gadget", "OBJECT"), (
        f"the endpoint introspected {served['name']!r} as {served['kind']!r}")
    assert fields == {"serial": ("NON_NULL", None), "label": ("SCALAR", "String"),
                      "weightGrams": ("SCALAR", "Int")}, f"the served fields are {fields!r}"

    listed = {}
    for attempt in range(8):
        listed = _types_by_name(appsync, api_id)
        if "Gadget" in listed:
            break
        time.sleep(min(2 ** attempt, 10))
    assert "Gadget" in listed, f"ListTypes never showed Gadget; it lists {sorted(listed)!r}"
    item = listed["Gadget"]
    single = appsync.get_type(apiId=api_id, typeName="Gadget", format="SDL")["type"]
    differing = sorted(k for k in set(item) | set(single) if item.get(k) != single.get(k))
    assert differing == [], (
        f"ListTypes and GetType disagree on {differing!r}: list={ {k: item.get(k) for k in differing}!r} "
        f"get={ {k: single.get(k) for k in differing}!r}")
    assert single["arn"] == created["arn"], "GetType returned an ARN other than the one CreateType minted"
    assert single["format"] == "SDL", f"GetType reports format {single.get('format')!r}"
    assert "Query" in listed, f"ListTypes omits the schema's Query type; it lists {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
