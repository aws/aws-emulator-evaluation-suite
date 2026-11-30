"""deploy-documentation-part-template-setting-read-only-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-documentation-part-template-setting-read-only-id-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
         "DELETE_COMPLETE", "DELETE_FAILED"}
_REST_API_ID = re.compile(r"^[a-z0-9]{10}$")
_DOC_PART_ID = re.compile(r"^[a-z0-9]{6}$")


def _status_of(cfn, stack_id: str, wanted: set, budget_s: float) -> str:
    """Read the stack every 2 s until its status is in ``wanted``; raise past the budget."""
    end = time.monotonic() + budget_s
    while True:
        st = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if st in wanted:
            return st
        if time.monotonic() > end:
            raise AssertionError(f"stack still {st!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE."""
    st = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if st == "DELETE_COMPLETE":
        return
    if st.endswith("_IN_PROGRESS") and st != "DELETE_IN_PROGRESS":
        _status_of(cfn, stack_id, _DONE, 300)
    cfn.delete_stack(StackName=stack_id)
    st = _status_of(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 300)
    if st != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {st!r}")


def _body(api_name: str, summary: str, part_id: str | None) -> str:
    props = {"RestApiId": {"Ref": "Api"}, "Location": {"Type": "API"},
             "Properties": json.dumps({"description": summary})}
    if part_id is not None:
        props["DocumentationPartId"] = part_id
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::ApiGateway::RestApi",
                    "Properties": {"Name": api_name,
                                   "EndpointConfiguration": {"Types": ["REGIONAL"]}}},
            "Doc": {"Type": "AWS::ApiGateway::DocumentationPart", "Properties": props},
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Api"}},
            "PartAttr": {"Value": {"Fn::GetAtt": ["Doc", "DocumentationPartId"]}},
        },
    })


def _rows(cfn, stack_id: str) -> list:
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    rows = [e for p in pages for e in p["StackEvents"]][::-1]
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in rows]


@tags("axis:rejection", "cap:c4", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DocumentationPart template that sets the read-only DocumentationPartId is not honoured.

    Without the property the same template deploys and GetAtt names the part the API serves.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    summary = ctx.unique_name("sim2real-docid-text-")
    chosen = "sim2realdocid"

    stacks = {}

    def _launch(key: str, part_id: str | None) -> str:
        name = ctx.unique_name(f"sim2real-docid-{key}-")
        ctx.on_cleanup(lambda k=key: k in stacks and _remove_stack(cfn, stacks[k]))
        stacks[key] = cfn.create_stack(
            StackName=name, TemplateBody=_body(name, summary, part_id),
            Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
        return stacks[key]

    ok_id = _launch("ok", None)
    st = _status_of(cfn, ok_id, _DONE, 300)
    assert st == "CREATE_COMPLETE", f"control stack ended {st!r}: {_rows(cfn, ok_id)!r}"
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=ok_id)["Stacks"][0]["Outputs"]}
    assert _REST_API_ID.match(outs["ApiId"]), (
        f"control Ref of the RestApi is not an API id: {len(outs['ApiId'])} chars")
    assert _DOC_PART_ID.match(outs["PartAttr"]), (
        f"control GetAtt DocumentationPartId is not a part id: {outs['PartAttr']!r}")
    part = apigw.get_documentation_part(restApiId=outs["ApiId"],
                                        documentationPartId=outs["PartAttr"])
    got = (part["location"]["type"], json.loads(part["properties"]))
    assert got == ("API", {"description": summary}), f"control part reads {got!r}"

    bad_id = _launch("set", chosen)
    st = _status_of(cfn, bad_id, _DONE, 300)
    rows = _rows(cfn, bad_id)
    assert st == "ROLLBACK_COMPLETE", f"stack setting DocumentationPartId ended {st!r}: {rows!r}"
    doc_states = [s for lid, s, _ in rows if lid == "Doc"]
    assert "CREATE_FAILED" in doc_states and "CREATE_COMPLETE" not in doc_states, (
        f"Doc resource went through {doc_states!r}, expected its create to be refused"
    )
    (why,) = [r or "" for lid, s, r in rows if lid == "Doc" and s == "CREATE_FAILED"]
    named = ("HandlerErrorCode: InvalidRequest" in why, "DocumentationPartId" in why)
    assert named == (True, True), (
        f"Doc CREATE_FAILED reason {why!r}: (InvalidRequest handler code, names the"
        f" read-only property) = {named!r}, expected both"
    )
    api_states = [s for lid, s, _ in rows if lid == "Api"]
    assert api_states[-1:] == ["DELETE_COMPLETE"], f"Api resource states {api_states!r}"
    outputs = cfn.describe_stacks(StackName=bad_id)["Stacks"][0].get("Outputs")
    assert outputs is None, f"a rolled-back stack published outputs {outputs!r}"

    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=bad_id)
    api_phys = {e.get("PhysicalResourceId") for p in pages for e in p["StackEvents"]
                if e["LogicalResourceId"] == "Api" and e["ResourceStatus"] == "CREATE_COMPLETE"}
    assert len(api_phys) == 1, f"Api physical ids in the events: {len(api_phys)}"
    (rolled_api,) = api_phys
    assert _REST_API_ID.match(rolled_api or ""), (
        f"the rolled-back Api's physical id is not an API id: {len(rolled_api or '')} chars")
    try:
        found = apigw.get_rest_api(restApiId=rolled_api)
    except ClientError as exc:
        msg = exc.response["Error"]["Message"]
        err = (exc.response["Error"]["Code"],
               msg.replace(ctx.account, "<account>").replace(rolled_api, "<api>"))
    else:
        raise AssertionError(f"the rolled-back RestApi still answers: {found.get('name')!r}")
    want = ("NotFoundException", "Invalid API identifier specified <account>:<api>")
    assert err == want, f"GetRestApi on the rolled-back API gave {err!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
