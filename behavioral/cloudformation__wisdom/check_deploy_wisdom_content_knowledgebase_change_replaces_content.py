"""deploy-wisdom-content-knowledgebase-change-replaces-content."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-wisdom-content-knowledgebase-change-replaces-content"
GROUP = "deploy"
SERVICES = ["cloudformation", "wisdom"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_CONTENT_GONE = ("ResourceNotFoundException", "Content does not exist.")
_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _uuid(value, what):
    """``value``, asserted to be a lowercase UUID, the form Wisdom gives every resource id."""
    assert _UUID.fullmatch(value), f"{what} is no UUID ({len(value)} chars)"
    return value


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _template(prefix: str, home: str | None) -> str:
    resources = {
        "Archive": {"Type": "AWS::Wisdom::KnowledgeBase",
                    "Properties": {"Name": f"{prefix}-archive", "KnowledgeBaseType": "CUSTOM"}},
        "Current": {"Type": "AWS::Wisdom::KnowledgeBase",
                    "Properties": {"Name": f"{prefix}-current", "KnowledgeBaseType": "CUSTOM"}},
    }
    outputs = {
        "ArchiveId": {"Value": {"Fn::GetAtt": ["Archive", "KnowledgeBaseId"]}},
        "CurrentId": {"Value": {"Fn::GetAtt": ["Current", "KnowledgeBaseId"]}},
    }
    parameters = {}
    if home is not None:
        parameters["Upload"] = {"Type": "String"}
        resources["Article"] = {"Type": "AWS::Wisdom::Content", "Properties": {
            "KnowledgeBaseId": {"Fn::GetAtt": [home, "KnowledgeBaseId"]},
            "Name": f"{prefix}-article",
            "Title": "Replacement article",
            "UploadId": {"Ref": "Upload"},
        }}
        outputs["ArticleId"] = {"Value": {"Fn::GetAtt": ["Article", "ContentId"]}}
        outputs["ArticleKb"] = {"Value": {"Fn::GetAtt": ["Article", "KnowledgeBaseArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Parameters": parameters,
                       "Resources": resources, "Outputs": outputs})


def _upload(ctx, wis, kb_id, body: bytes) -> str:
    """Stage ``body`` as a text/plain upload in ``kb_id`` and return its upload id."""
    up = wis.start_content_upload(knowledgeBaseId=kb_id, contentType="text/plain")
    req = urllib.request.Request(ctx.endpoint_url(up["url"]), data=body, method="PUT",
                                 headers=dict(up["headersToInclude"]))
    with urllib.request.urlopen(req, timeout=30,
                                context=_ssl_context(ctx.http_verify)) as resp:
        assert resp.status == 200, f"upload PUT answered {resp.status}"
    assert 1 <= len(up["uploadId"]) <= 1200, f"uploadId length {len(up['uploadId'])} outside 1..1200"
    return up["uploadId"]


def _download(ctx, url: str) -> bytes:
    with urllib.request.urlopen(ctx.endpoint_url(url), timeout=30,
                                context=_ssl_context(ctx.http_verify)) as resp:
        return resp.read()


def _active(wis, kb_id, content_id):
    return until(lambda: wis.get_content(knowledgeBaseId=kb_id, contentId=content_id)["content"],
                 lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED"), timeout_s=120.0)


def _articles(wis, kb_id, name):
    return sorted(c["contentId"] for c in paginate(
        wis, "list_contents", "contentSummaries", knowledgeBaseId=kb_id) if c["name"] == name)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Moving CloudFormation Wisdom content to another knowledge base replaces it: a new content id
    in the second knowledge base serves the new upload, and the first one no longer holds it.
    """
    wis = ctx.client("wisdom")
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-wiscont-")
    name = f"{stack}-article"
    first_body, second_body = b"archived article body\n", b"current article body\n"

    stack_id = create_stack(ctx, cfn, stack, _template(stack, None))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    kbs = stack_outputs(cfn, stack_id)
    archive = _uuid(kbs["ArchiveId"], "the first KnowledgeBaseId")
    current = _uuid(kbs["CurrentId"], "the second KnowledgeBaseId")

    first_upload = _upload(ctx, wis, archive, first_body)
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(stack, "Archive"),
                     Parameters=[{"ParameterKey": "Upload", "ParameterValue": first_upload}])
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"content create ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}")
    old_id = _uuid(stack_outputs(cfn, stack_id)["ArticleId"], "the first ContentId")
    old = _active(wis, archive, old_id)
    assert (old["status"], old["name"]) == ("ACTIVE", name), f"first content {old!r}"
    assert _download(ctx, old["url"]) == first_body, "first content serves another body"

    second_upload = _upload(ctx, wis, current, second_body)
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-move", ChangeSetType="UPDATE",
        TemplateBody=_template(stack, "Current"),
        Parameters=[{"ParameterKey": "Upload", "ParameterValue": second_upload}])["Id"]
    cs = until(lambda: cfn.describe_change_set(ChangeSetName=cs_id),
               lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=120.0)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set {cs['Status']!r}: {cs.get('StatusReason')!r}"
    plan = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
             c["ResourceChange"].get("Replacement"),
             {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
              for d in c["ResourceChange"].get("Details", [])
              if d["Target"].get("Attribute") == "Properties"})
            for c in paginate(cfn, "describe_change_set", "Changes", ChangeSetName=cs_id)]
    assert [p[:3] for p in plan] == [("Article", "Modify", "True")], f"planned changes {plan!r}"
    assert plan[0][3].get("KnowledgeBaseId") == "Always", f"Article targets {plan[0][3]!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"move ended {status!r}: {decisive_rows(stack_events(cfn, stack_id), 'Article')!r}")

    moved = stack_outputs(cfn, stack_id)
    new_id = _uuid(moved["ArticleId"], "the moved ContentId")
    kb_arn = f"arn:{wis.meta.partition}:wisdom:{ctx.region}:{ctx.account}:knowledge-base/{current}"
    assert moved["ArticleKb"] == kb_arn, "KnowledgeBaseArn is not the second knowledge base's ARN"
    assert new_id != old_id, f"the moved content kept its id {new_id!r}"
    new = _active(wis, current, new_id)
    got = (new["status"], new["name"], new["knowledgeBaseId"], new["knowledgeBaseArn"])
    assert got == ("ACTIVE", name, current, kb_arn), f"moved content {got!r}"
    assert _download(ctx, new["url"]) == second_body, "moved content serves another body"
    until_raises(lambda: wis.get_content(knowledgeBaseId=archive, contentId=old_id))
    expect_error(lambda: wis.get_content(knowledgeBaseId=archive, contentId=old_id),
                 *_CONTENT_GONE)
    left = until(lambda: _articles(wis, archive, name), lambda r: r == [])
    assert left == [], f"the first knowledge base still lists {left!r}"
    listed = until(lambda: _articles(wis, current, name), bool)
    assert listed == [new_id], f"the second knowledge base lists {listed!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: wis.get_knowledge_base(knowledgeBaseId=current))
    expect_error(lambda: wis.get_knowledge_base(knowledgeBaseId=current),
                 "ResourceNotFoundException", "Knowledge Base does not exist.")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
