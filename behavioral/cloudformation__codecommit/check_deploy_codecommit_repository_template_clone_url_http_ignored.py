"""deploy-codecommit-repository-template-clone-url-http-ignored."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-codecommit-repository-template-clone-url-http-ignored"
GROUP = "deploy"
SERVICES = ["cloudformation", "codecommit"]

_REPOSITORY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# CloudFormation helpers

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


# ---- Check-specific: the template, then run(). ----


def _repository_template(name, claimed_url):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Source": {"Type": "AWS::CodeCommit::Repository", "Properties": {
            "RepositoryName": name,
            # A read-only attribute written as a property: the service, not the template, sets it.
            "CloneUrlHttp": claimed_url,
        }}},
        "Outputs": {
            "SourceRef": {"Value": {"Ref": "Source"}},
            "SourceHttpUrl": {"Value": {"Fn::GetAtt": ["Source", "CloneUrlHttp"]}},
        },
    })


def _ids_named(cc, name):
    """Every repositoryId ListRepositories reports under ``name``."""
    return [r["repositoryId"]
            for r in paginate(cc, "list_repositories", "repositories")
            if r["repositoryName"] == name]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CloneUrlHttp is read-only: a template value for it is ignored, and Fn::GetAtt returns the
    HTTPS clone URL CodeCommit itself assigns, which names the repository in its path.
    """
    cfn = ctx.client("cloudformation")
    cc = ctx.client("codecommit")
    name = ctx.unique_name("sim2real-cchttp-")
    claimed = f"https://example.com/v1/repos/{name}"

    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-cchttpstack-"),
                            _repository_template(name, claimed))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)

    listed = until(lambda: _ids_named(cc, name), bool)
    assert len(listed) == 1 and _REPOSITORY_ID.fullmatch(listed[0]), (
        f"ListRepositories under the name: {len(listed)} ids, "
        f"UUID-shaped: {[bool(_REPOSITORY_ID.fullmatch(i)) for i in listed]}"
    )
    assert out["SourceRef"] != name, "Ref returned the repository name, not its id"
    assert listed == [out["SourceRef"]], (
        f"ListRepositories ids under the name: {len(listed)}, Ref among them: "
        f"{out['SourceRef'] in listed}"
    )
    meta = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert out["SourceHttpUrl"] == meta["cloneUrlHttp"], (
        f"GetAtt CloneUrlHttp {out['SourceHttpUrl']!r} != GetRepository {meta['cloneUrlHttp']!r}"
    )
    assert out["SourceHttpUrl"] != claimed, "the repository took the template's CloneUrlHttp"
    parts = urlsplit(out["SourceHttpUrl"])
    assert (parts.scheme, parts.path, parts.query) == ("https", f"/v1/repos/{name}", ""), (
        f"the clone URL has scheme {parts.scheme!r}, path {parts.path!r}, query {parts.query!r}"
    )
    assert parts.hostname != urlsplit(claimed).hostname, (
        "the clone URL points at the template's host"
    )

    delete_stack(cfn, stack_id)
    until_raises(lambda: cc.get_repository(repositoryName=name))
    try:
        gone = cc.get_repository(repositoryName=name)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the repository still answers after the stack delete: {gone!r}")
    assert got == ("RepositoryDoesNotExistException", f"{name} for {ctx.account}"), (
        f"GetRepository after the stack delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
