"""deploy-cfn-apigatewayv2-authorizer-apiid-change-replaces-authorizer."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-authorizer-apiid-change-replaces-authorizer"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

#: Upper bound on one stack operation, only so a stuck one cannot hang the check.
_OP_CAP_S = 600.0
_TICK_S = 3.0
_STACK_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_AUDIENCE = "sim2real-audience"
_IDENTITY = "$request.header.Authorization"


def _document(prefix: str, holder: str, label: str) -> str:
    """Two HTTP APIs, a user pool as JWT issuer, and one JWT authorizer on ``holder``."""

    def http_api(part: str) -> dict:
        return {
            "Type": "AWS::ApiGatewayV2::Api",
            "Properties": {
                "Name": f"{prefix}-{part}",
                "ProtocolType": "HTTP",
                "DisableExecuteApiEndpoint": True,
                "Tags": {"sim2real": CHECK},
            },
        }

    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Issuer": {
                    "Type": "AWS::Cognito::UserPool",
                    "Properties": {
                        "UserPoolName": f"{prefix}-pool",
                        "UserPoolTags": {"sim2real": CHECK},
                    },
                },
                "LeftApi": http_api("left"),
                "RightApi": http_api("right"),
                "Gate": {
                    "Type": "AWS::ApiGatewayV2::Authorizer",
                    "Properties": {
                        "ApiId": {"Ref": holder},
                        "AuthorizerType": "JWT",
                        "Name": label,
                        "IdentitySource": [_IDENTITY],
                        "JwtConfiguration": {
                            "Audience": [_AUDIENCE],
                            "Issuer": {"Fn::GetAtt": ["Issuer", "ProviderURL"]},
                        },
                    },
                },
            },
        }
    )


def _wait_quiet(cfn, stack_id: str) -> str:
    """Poll until the stack leaves every in-progress status, and return where it landed."""
    limit = time.monotonic() + _OP_CAP_S
    while True:
        state = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not state.endswith("_IN_PROGRESS"):
            return state
        if time.monotonic() > limit:
            raise AssertionError(f"stack stayed {state!r} for over {_OP_CAP_S}s")
        time.sleep(_TICK_S)


def _ids_by_logical(cfn, stack_id: str) -> dict:
    found = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in found}


def _failure(fn) -> tuple:
    """(code, message) ``fn`` fails with; if it succeeds, that success is the failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _authorizers(agw, api_id: str) -> list:
    out, token = [], None
    while True:
        page = agw.get_authorizers(ApiId=api_id, **({"NextToken": token} if token else {}))
        out += [(a["AuthorizerId"], a["Name"]) for a in page.get("Items", [])]
        token = page.get("NextToken")
        if not token:
            return out


def _every_api(agw) -> list:
    items, token = [], None
    while True:
        page = agw.get_apis(**({"NextToken": token} if token else {}))
        items += page.get("Items", [])
        token = page.get("NextToken")
        if not token:
            return items


def _remove(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a JWT Authorizer keeps it, while a new create-only ApiId replaces it: the new
    authorizer lives on the other API with the same issuer, and the old id stops resolving.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    prefix = ctx.unique_name("sim2real-xsvc-jwt-")
    stack = ctx.unique_name("sim2real-xsvc-auth-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_document(prefix, "LeftApi", "gate-a"), Tags=_STACK_TAGS
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove(cfn, sid))
    state = _wait_quiet(cfn, stack_id)
    assert state == "CREATE_COMPLETE", f"stack create ended {state!r}, wanted CREATE_COMPLETE"

    ids = _ids_by_logical(cfn, stack_id)
    left, right, before = ids["LeftApi"], ids["RightApi"], ids["Gate"]
    first = agw.get_authorizer(ApiId=left, AuthorizerId=before)
    issuer = first["JwtConfiguration"]["Issuer"]
    assert first["Name"] == "gate-a", f"the authorizer is named {first['Name']!r}, not 'gate-a'"
    assert first["JwtConfiguration"]["Audience"] == [_AUDIENCE], (
        f"the audience reads back {first['JwtConfiguration']['Audience']!r}"
    )
    assert issuer.endswith("/" + ids["Issuer"]), "the issuer must name the stack's user pool"

    # Control: Name is mutable, so the same authorizer is updated.
    cfn.update_stack(StackName=stack_id, TemplateBody=_document(prefix, "LeftApi", "gate-b"))
    state = _wait_quiet(cfn, stack_id)
    assert state == "UPDATE_COMPLETE", f"rename ended {state!r}, wanted UPDATE_COMPLETE"
    assert _ids_by_logical(cfn, stack_id)["Gate"] == before, "a rename must keep the id"
    assert _authorizers(agw, left) == [(before, "gate-b")], (
        f"after the rename the left API lists {_authorizers(agw, left)!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_document(prefix, "RightApi", "gate-b"))
    state = _wait_quiet(cfn, stack_id)
    assert state == "UPDATE_COMPLETE", f"ApiId change ended {state!r}, wanted UPDATE_COMPLETE"
    later = _ids_by_logical(cfn, stack_id)
    replaced = later["Gate"]
    assert replaced != before, "a changed ApiId must yield a new authorizer id"
    assert (later["LeftApi"], later["RightApi"]) == (left, right), "both APIs must stay put"

    moved = agw.get_authorizer(ApiId=right, AuthorizerId=replaced)
    got = (moved["Name"], moved["AuthorizerType"], moved["IdentitySource"],
           moved["JwtConfiguration"]["Issuer"], moved["JwtConfiguration"]["Audience"])
    want = ("gate-b", "JWT", [_IDENTITY], issuer, [_AUDIENCE])
    assert got == want, f"the replacement authorizer reads {got!r}, expected {want!r}"
    assert _authorizers(agw, right) == [(replaced, "gate-b")], "right API: only the new one"
    assert _authorizers(agw, left) == [], "the left API must have lost its authorizer"
    code, msg = _failure(lambda: agw.get_authorizer(ApiId=left, AuthorizerId=before))
    assert (code, msg) == ("NotFoundException", "Invalid Authorizer identifier specified"), (
        f"the replaced authorizer answered {code!r}: {msg!r}"
    )

    _remove(cfn, stack_id)
    end = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert end == "DELETE_COMPLETE", f"the stack delete ended {end!r}"
    survivors = {left, right} & {a["ApiId"] for a in _every_api(agw)}
    assert not survivors, f"{len(survivors)} of the stack's APIs outlived the stack delete"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
