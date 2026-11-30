"""js-resolver-util-str-normalize-applies-unicode-forms."""
from __future__ import annotations

import json
import time
import unicodedata

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-util-str-normalize-applies-unicode-forms"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SCHEMA = """
type Query {
  forms(text: String!): String
  oddForm(text: String!): String
}
"""

_FORMS_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: ctx.args.text };
}

export function response(ctx) {
  const t = ctx.result;
  return JSON.stringify({
    nfc: util.str.normalize(t, 'nfc'),
    nfd: util.str.normalize(t, 'nfd'),
    nfkc: util.str.normalize(t, 'nfkc'),
    nfkd: util.str.normalize(t, 'nfkd'),
  });
}
"""

# The same call with a form name outside the four documented ones.
_ODD_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: ctx.args.text };
}

export function response(ctx) {
  return util.str.normalize(ctx.result, 'nfx');
}
"""

_QUERY = "query Q($t: String!) { forms(text: $t) oddForm(text: $t) }"


def _ignore_missing(undo):
    """A cleanup for ``undo``; AppSync's NotFoundException means it is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _await_schema(appsync, api_id, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {state['status']!r} after {budget_s}s")
        time.sleep(2)


def _ask(ctx, url, key, variables):
    """POST the query; a key that has not reached the edge yet answers 401, so retry that only."""
    for attempt in range(8):
        resp = requests.post(
            ctx.endpoint_url(url),
            json={"query": _QUERY, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if resp.status_code != 401:
            return resp
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"API key still refused after retries: {resp.status_code} {resp.text!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """util.str.normalize in an APPSYNC_JS resolver applies NFC, NFD, NFKC and NFKD as Unicode defines
    them, while a form name outside those four yields an empty string, not an error.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/str-helpers-in-util-str-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jsstr-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real str caller")["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _await_schema(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="text_source", type="NONE")
    ctx.on_cleanup(
        _ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="text_source"))
    )
    for field, code in (("forms", _FORMS_CODE), ("oddForm", _ODD_CODE)):
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName="text_source",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=code,
        )
        ctx.on_cleanup(
            _ignore_missing(
                lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f)
            )
        )

    # A combining acute accent, an fi ligature, a precomposed ring-A and a fullwidth digit: each
    # form treats at least one of them differently.
    text = "Cafe\u0301 \ufb01 \u00c5 \uff17"
    resp = _ask(ctx, api["uris"]["GRAPHQL"], key_id, {"t": text})
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text!r}"
    body = resp.json()

    forms = json.loads(body["data"]["forms"])
    for form in ("nfc", "nfd", "nfkc", "nfkd"):
        want = unicodedata.normalize(form.upper(), text)
        assert forms[form] == want, f"normalize({form!r}) gave {forms[form]!r}, Unicode gives {want!r}"
    assert forms["nfc"] != forms["nfd"], f"NFC and NFD agreed on {text!r}: {forms!r}"
    assert forms["nfkc"] != forms["nfc"], f"NFKC kept the compatibility characters: {forms!r}"

    # An unrecognised form name is not an error: the field resolves, to an empty string.
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    odd = body["data"]["oddForm"]
    assert odd == "", f"normalize(text, 'nfx') answered {odd!r}, expected an empty string"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
