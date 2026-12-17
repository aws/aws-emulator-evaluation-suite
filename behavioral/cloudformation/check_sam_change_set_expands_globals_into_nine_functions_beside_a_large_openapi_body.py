"""sam-change-set-expands-globals-into-nine-functions-beside-a-large-openapi-body."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sam-change-set-expands-globals-into-nine-functions-beside-a-large-openapi-body"
GROUP = "transform"
SERVICES = ["cloudformation"]

_SRC = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'ok'}\n"
_FUNCTIONS = [f"Worker{i}" for i in range(1, 10)]
_GLOBAL_ENV = {"STAGE_LABEL": "blue"}
_TARGET_BYTES = 37000
_BODY_LIMIT = 51200


def _schema(i: int) -> dict:
    return {
        "type": "object",
        "required": ["id", "name"],
        "description": f"Ledger record kind {i:03d} with an identifier, a name and counters.",
        "properties": {
            "id": {"type": "string", "maxLength": 64},
            "name": {"type": "string", "minLength": 1},
            "count": {"type": "integer", "minimum": 0},
            "labels": {"type": "array", "items": {"type": "string"}},
        },
    }


def _openapi(schemas: dict) -> dict:
    paths = {}
    for fn in _FUNCTIONS:
        uri = {"Fn::Sub": "arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/"
                          f"2015-03-31/functions/${{{fn}.Arn}}/invocations"}
        paths[f"/{fn.lower()}"] = {"get": {
            "security": [{"sigv4": []}],
            "responses": {"200": {"description": "ok"}},
            "x-amazon-apigateway-integration": {
                "type": "aws_proxy", "httpMethod": "POST", "uri": uri},
        }}
    return {
        "openapi": "3.0.1",
        "info": {"title": "ledger", "version": "1.0"},
        "paths": paths,
        "components": {
            "securitySchemes": {"sigv4": {
                "type": "apiKey", "name": "Authorization", "in": "header",
                "x-amazon-apigateway-authtype": "awsSigv4"}},
            "schemas": schemas,
        },
    }


def _template(n_schemas: int) -> str:
    resources = {
        "ExecRole": {"Type": "AWS::IAM::Role", "Properties": {
            "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole"}]}}},
        "LedgerApi": {"Type": "AWS::Serverless::Api", "Properties": {
            "StageName": "v1",
            "EndpointConfiguration": {"Type": "REGIONAL"},
            "DefinitionBody": _openapi({f"Kind{i:03d}": _schema(i) for i in range(n_schemas)}),
        }},
    }
    for fn in _FUNCTIONS:
        props = {"InlineCode": _SRC, "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}}
        if fn == "Worker9":
            props["MemorySize"] = 512
            props["Environment"] = {"Variables": {"EXTRA_FLAG": "on"}}
        resources[fn] = {"Type": "AWS::Serverless::Function", "Properties": props}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": "AWS::Serverless-2016-10-31",
        "Globals": {"Function": {
            "Runtime": "python3.12", "Handler": "index.handler", "MemorySize": 256,
            "Timeout": 9, "Environment": {"Variables": dict(_GLOBAL_ENV)}}},
        "Resources": resources,
    })


def _sized_template() -> tuple[str, int]:
    """The smallest schema count whose template reaches the target size."""
    n = 1
    while len(_template(n).encode()) < _TARGET_BYTES:
        n += 1
    return _template(n), n


def _budget(ctx, floor_s: float) -> float:
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 60.0)


def _drop_stack(cf, stack_id: str, budget_s: float) -> None:
    """Delete the stack by id and poll until DELETE_COMPLETE; any other end raises."""
    deadline = time.monotonic() + budget_s
    cf.delete_stack(StackName=stack_id)
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended at {status!r}")
        time.sleep(2)


def _changes(cf, change_set_id: str) -> list:
    rows, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cf.describe_change_set(ChangeSetName=change_set_id, **kw)
        rows.extend(page.get("Changes", []))
        token = page.get("NextToken")
        if not token:
            return rows


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A 37 KB SAM template with Globals and nine functions yields a CREATE_COMPLETE change set.

    The processed template copies the Globals into every function, a local value overriding and
    maps merging, and keeps every OpenAPI schema of the inline Body.

    Reference: https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-specification-template-anatomy-globals.html
    """
    cf = ctx.client("cloudformation")
    body, n_schemas = _sized_template()
    size = len(body.encode())
    assert _TARGET_BYTES <= size < _BODY_LIMIT, f"template is {size} bytes"

    stack = ctx.unique_name("sim2real-samglob-")
    created = {}

    def _cleanup():
        if "id" in created:
            _drop_stack(cf, created["id"], _budget(ctx, 120.0))

    ctx.on_cleanup(_cleanup)
    resp = cf.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM", "CAPABILITY_AUTO_EXPAND"],
        Tags=[{"Key": "sim2real", "Value": stack}],
    )
    created["id"] = resp["StackId"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:stack/{stack}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        created["id"]), "StackId is not a stack ARN of this Region and account"
    cs_id = resp["Id"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:{ctx.account}:changeSet/sim2real-create/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}",
        cs_id), "change set Id is not a change set ARN of this Region and account"

    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r}")
        time.sleep(2)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set ended {cs['Status']!r}/{cs['ExecutionStatus']!r}: {cs.get('StatusReason')!r}"
    )

    added = sorted(
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["ResourceType"])
        for c in _changes(cf, cs_id) if c["ResourceChange"]["Action"] == "Add"
    )
    want_fns = [(fn, "AWS::Lambda::Function") for fn in _FUNCTIONS]
    assert [a for a in added if a[1] == "AWS::Lambda::Function"] == want_fns, f"adds {added!r}"
    assert [a for a in added if a[1] == "AWS::ApiGateway::RestApi"] == [
        ("LedgerApi", "AWS::ApiGateway::RestApi")], f"adds {added!r}"
    assert ("LedgerApiv1Stage", "AWS::ApiGateway::Stage") in added, f"adds {added!r}"

    processed = cf.get_template(StackName=created["id"], ChangeSetName=cs_id,
                                TemplateStage="Processed")["TemplateBody"]
    if isinstance(processed, str):
        processed = json.loads(processed)
    assert "Globals" not in processed and "Transform" not in processed, (
        f"processed template keeps keys {sorted(processed)!r}"
    )
    res = processed["Resources"]
    for fn in _FUNCTIONS:
        props = res[fn]["Properties"]
        memory = 512 if fn == "Worker9" else 256
        env = dict(_GLOBAL_ENV, EXTRA_FLAG="on") if fn == "Worker9" else dict(_GLOBAL_ENV)
        got = (res[fn]["Type"], props.get("Runtime"), props.get("Handler"),
               props.get("MemorySize"), props.get("Timeout"), props.get("Environment"))
        want = ("AWS::Lambda::Function", "python3.12", "index.handler", memory, 9,
                {"Variables": env})
        assert got == want, f"{fn} processed as {got!r}, expected {want!r}"
        assert props.get("Code") == {"ZipFile": _SRC}, f"{fn} code {props.get('Code')!r}"

    api = res["LedgerApi"]
    assert api["Type"] == "AWS::ApiGateway::RestApi", f"LedgerApi is {api['Type']!r}"
    rest_body = api["Properties"]["Body"]
    schemas = rest_body["components"]["schemas"]
    assert sorted(schemas) == [f"Kind{i:03d}" for i in range(n_schemas)], (
        f"{len(schemas)} schemas survive, expected {n_schemas}"
    )
    assert schemas["Kind007"] == _schema(7), f"schema Kind007 reads {schemas['Kind007']!r}"
    assert sorted(rest_body["paths"]) == sorted(f"/{fn.lower()}" for fn in _FUNCTIONS), (
        f"paths {sorted(rest_body['paths'])!r}"
    )

    _drop_stack(cf, created["id"], _budget(ctx, 60.0))
    try:
        gone = cf.describe_stacks(StackName=stack)
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        want = ("ValidationError", f"Stack with id {stack} does not exist")
        assert got == want, f"stack read by name after delete: {got!r}, expected {want!r}"
    else:
        raise AssertionError(f"the deleted stack still describes by name: {gone['Stacks']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
