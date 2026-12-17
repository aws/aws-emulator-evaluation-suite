"""deploy-codecommit-repository-get-att-unknown-clone-url-attribute-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-codecommit-repository-get-att-unknown-clone-url-attribute-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "codecommit"]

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

# A clone URL the template asserts for itself; the repository is never served from here.
_TEMPLATE_URL = "https://example.com/git/handwritten.git"


def _template(repo_name, attribute):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Repository": {"Type": "AWS::CodeCommit::Repository", "Properties": {
            "RepositoryName": repo_name, "CloneUrlHttp": _TEMPLATE_URL}}},
        "Outputs": {"HttpUrl": {"Value": {"Fn::GetAtt": f"Repository.{attribute}"}}},
    })


def _listed(codecommit, repo_name):
    """Whether ListRepositories names ``repo_name``."""
    pairs = paginate(codecommit, "list_repositories", "repositories")
    return any(p["repositoryName"] == repo_name for p in pairs)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt CloneUrlHttp returns CodeCommit's URL, never the template's read-only value, and
    the same template asking for an attribute the type lacks rolls back, deleting its repository.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codecommit-repository.html
    """
    cfn = ctx.client("cloudformation")
    codecommit = ctx.client("codecommit")
    good_repo = ctx.unique_name("sim2real-ccurl-")
    bad_repo = ctx.unique_name("sim2real-ccurlbad-")
    bad_stack = ctx.unique_name("sim2real-ccurlbadstack-")

    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-ccurlstack-"),
                            _template(good_repo, "CloneUrlHttp"))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    until(lambda: _listed(codecommit, good_repo), bool)
    repo = codecommit.get_repository(repositoryName=good_repo)["repositoryMetadata"]
    got_url = stack_outputs(cfn, stack_id)["HttpUrl"]
    assert got_url == repo["cloneUrlHttp"], (
        f"GetAtt CloneUrlHttp {got_url!r} != GetRepository cloneUrlHttp {repo['cloneUrlHttp']!r}"
    )
    assert got_url != _TEMPLATE_URL, f"GetAtt CloneUrlHttp echoed the template value {got_url!r}"
    parts = urlparse(got_url)
    assert (parts.scheme, parts.path) == ("https", f"/v1/repos/{good_repo}"), (
        f"CloneUrlHttp scheme and path {(parts.scheme, parts.path)!r}"
    )

    bad_id = create_stack(ctx, cfn, bad_stack, _template(bad_repo, "CloneUrlHttps"))
    status = wait_stack(cfn, bad_id)
    rows = decisive_rows(stack_events(cfn, bad_id))
    assert status == "ROLLBACK_COMPLETE", f"unknown-attribute stack ended {status!r}: {rows!r}"
    repo_rows = decisive_rows(stack_events(cfn, bad_id), "Repository")
    assert repo_rows == [("Repository", "CREATE_COMPLETE"), ("Repository", "DELETE_COMPLETE")], (
        f"the refused stack's repository went through {repo_rows!r}"
    )
    until_raises(lambda: codecommit.get_repository(repositoryName=bad_repo))
    got = _refusal(lambda: codecommit.get_repository(repositoryName=bad_repo))
    want = ("RepositoryDoesNotExistException", f"{bad_repo} for {ctx.account}")
    assert got == want, f"GetRepository of the refused stack's repository answered {got!r}"

    delete_stack(cfn, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
