"""deploy-lambda-runtime-alias-runtime-name-change-replaces-alias."""
from __future__ import annotations

import base64
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-lambda-runtime-alias-runtime-name-change-replaces-alias"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda-core"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack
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


_UPDATE_BUDGET_S = 600.0
_BASE_IMAGE = (
    "public.ecr.aws/lambda/provided:al2023"
    "@sha256:22bf663c42c601e43a2bbf21f0f73710494e23447c391fa695908296dc6c9f54"
)
_ENTRYPOINT = "#!/bin/sh\n# A runtime image whose versions are only declared, never invoked.\nexit 0\n"


def _cap(ctx, seconds):
    """``seconds`` held under the runner's remaining time, with a margin for cleanup."""
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 30.0))


def _docker(ctx, env, args, seconds, stdin=None):
    """One docker command that must exit 0; its stdout."""
    proc = subprocess.run(["docker", *args], env=env, input=stdin, capture_output=True, text=True,
                          timeout=_cap(ctx, seconds))
    assert proc.returncode == 0, (
        f"docker {args[0]} exited {proc.returncode}: {(proc.stdout + proc.stderr)[-800:]!r}")
    return proc.stdout


def _remove_repository(ecr, repo_name):
    try:
        ecr.delete_repository(repositoryName=repo_name, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise


def _remove_local_tag(env, ref):
    proc = subprocess.run(["docker", "image", "rm", "-f", ref], env=env, capture_output=True,
                          text=True, timeout=120)
    if proc.returncode != 0 and "No such image" not in proc.stderr:
        raise RuntimeError(f"docker image rm {ref!r} exited {proc.returncode}: {proc.stderr[-400:]!r}")


def _runtime_image(ctx, runtime_prefix):
    """Push a check-built image to an own repository Lambda may read for runtimes named
    ``runtime_prefix``*; return its URI. The repository outlives every stack that uses it."""
    require_tools("docker")
    ecr = ctx.client("ecr")
    workdir = Path(tempfile.mkdtemp(prefix="sim2real-xsvc-img-"))
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    env = ctx.subprocess_env()
    if not env.get("DOCKER_CONFIG"):
        (workdir / "docker").mkdir(mode=0o700)
        env["DOCKER_CONFIG"] = str(workdir / "docker")
    repo_name = ctx.unique_name("sim2real-xsvc-rtimg-").lower()
    repo = ecr.create_repository(repositoryName=repo_name,
                                 tags=[{"Key": "sim2real", "Value": CHECK}])["repository"]
    ctx.on_cleanup(lambda r=repo_name: _remove_repository(ecr, r))
    partition = repo["repositoryArn"].split(":")[1]
    ecr.set_repository_policy(repositoryName=repo_name, policyText=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "LambdaRuntimePull", "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:lambda:{ctx.region}:{ctx.account}"
                                             f":runtime/{runtime_prefix}*"},
            },
        }],
    }))
    context = workdir / "context"
    context.mkdir()
    (context / "bootstrap").write_text(_ENTRYPOINT)
    (context / "bootstrap").chmod(0o755)
    (context / "Dockerfile").write_text(f"FROM {_BASE_IMAGE}\nCOPY bootstrap /var/runtime/bootstrap\n")
    token = ecr.get_authorization_token()["authorizationData"][0]
    password = base64.b64decode(token["authorizationToken"]).decode().split(":", 1)[1]
    registry = urlsplit(ctx.endpoint_url(token["proxyEndpoint"])).netloc
    _docker(ctx, env, ["login", "--username", "AWS", "--password-stdin", registry], 120,
            stdin=password)
    ref = f"{registry}/{repo_name}:r1"
    ctx.on_cleanup(lambda: _remove_local_tag(env, ref))
    _docker(ctx, env, ["build", "--platform", "linux/amd64", "-t", ref, str(context)], 600)
    _docker(ctx, env, ["push", ref], 600)
    return f"{repo['repositoryUri']}:r1"


def _update_via_change_set(cf, stack_id, template, logical_id):
    """UPDATE change set for ``template``; return the ``ResourceChange`` it plans for
    ``logical_id`` after executing it and waiting the stack out."""
    made = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-replace",
                                ChangeSetType="UPDATE", TemplateBody=template)
    planned = until(lambda: cf.describe_change_set(ChangeSetName=made["Id"]),
                    lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=180.0)
    assert planned["Status"] == "CREATE_COMPLETE", (
        f"change set ended {planned['Status']!r}: {planned.get('StatusReason')!r}")
    changes = [c["ResourceChange"] for c in planned["Changes"]
               if c["ResourceChange"]["LogicalResourceId"] == logical_id]
    assert len(changes) == 1, f"the change set plans {planned['Changes']!r} for {logical_id!r}"
    cf.execute_change_set(ChangeSetName=made["Id"])
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_BUDGET_S)
    assert status == "UPDATE_COMPLETE", (
        f"the update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    return changes[0]


def _replacement_of(change, prop):
    """The fields of a planned resource change that say whether and why it is replaced."""
    details = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"), d.get("ChangeSource"))
               for d in change.get("Details", []) if d["Target"].get("Attribute") == "Properties"]
    return (change["Action"], change.get("Replacement"), [d for d in details if d[0] == prop])


def _template(left_rt, right_rt, alias_on, image_uri):
    def version(runtime_name, depends):
        return {"Type": "AWS::Lambda::RuntimeVersion", "DependsOn": depends,
                "Properties": {"RuntimeName": runtime_name, "Name": "5.0", "ImageUri": image_uri}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Left": {"Type": "AWS::Lambda::Runtime", "Properties": {"Name": left_rt}},
            "Right": {"Type": "AWS::Lambda::Runtime", "Properties": {"Name": right_rt}},
            "LeftVersion": version(left_rt, "Left"),
            "RightVersion": version(right_rt, "Right"),
            "Alias": {"Type": "AWS::Lambda::RuntimeAlias",
                      "DependsOn": ["LeftVersion", "RightVersion"],
                      "Properties": {"RuntimeName": alias_on, "Name": "edge",
                                     "RuntimeVersion": "5.0"}},
        },
        "Outputs": {
            "AliasArn": {"Value": {"Fn::GetAtt": ["Alias", "Arn"]}},
            "AliasTarget": {"Value": {"Fn::GetAtt": ["Alias", "RuntimeVersionArn"]}},
        },
    })


def _aliases(core, runtime_name):
    """``(Name, RuntimeVersionArn, State)`` of every alias ListRuntimeAliases reports, sorted."""
    return sorted((a["Name"], a.get("RuntimeVersionArn"), a.get("State"))
                  for a in paginate(core, "list_runtime_aliases", "Items", RuntimeName=runtime_name))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Moving an AWS::Lambda::RuntimeAlias to another runtime replaces it: RuntimeName is
    create-only, so the alias is created on the new runtime's version and leaves the old runtime.
    """
    cf = ctx.client("cloudformation")
    core = ctx.client("lambda-core")
    prefix = ctx.unique_name("sim2real-xsvc-rr-").lower()
    left_rt, right_rt = f"{prefix}-l", f"{prefix}-r"
    image_uri = _runtime_image(ctx, prefix)

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-ramove-"),
                            _template(left_rt, right_rt, left_rt, image_uri))
    status = wait_stack(cf, stack_id, timeout_s=_UPDATE_BUDGET_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}")
    base = f"arn:{stack_id.split(':')[1]}:lambda:{ctx.region}:{ctx.account}:runtime"
    left_alias, right_alias = f"{base}/{left_rt}/alias/edge", f"{base}/{right_rt}/alias/edge"
    left_version, right_version = f"{base}/{left_rt}/version/5.0", f"{base}/{right_rt}/version/5.0"
    first = stack_outputs(cf, stack_id)
    old = core.get_runtime_alias(RuntimeName=left_rt, Name="edge")
    assert (first["AliasArn"], first["AliasTarget"], old["Arn"], old["State"]) == (
        left_alias, left_version, left_alias, "ACTIVE"), (
        f"before the move GetAtt {first!r}, GetRuntimeAlias {(old['Arn'], old['State'])!r}")

    change = _update_via_change_set(cf, stack_id, _template(left_rt, right_rt, right_rt, image_uri),
                                    "Alias")
    planned = _replacement_of(change, "RuntimeName")
    assert planned == ("Modify", "True", [("RuntimeName", "Always", "DirectModification")]), (
        f"the change set plans {planned!r} for the moved alias")

    second = stack_outputs(cf, stack_id)
    assert (second["AliasArn"], second["AliasTarget"]) == (right_alias, right_version), (
        f"after the move GetAtt {second!r}")
    on_right = until(lambda: _aliases(core, right_rt),
                     lambda rows: rows == [("edge", right_version, "ACTIVE")], timeout_s=120.0)
    assert on_right == [("edge", right_version, "ACTIVE")], (
        f"ListRuntimeAliases on the new runtime: {on_right!r}")
    on_left = until(lambda: _aliases(core, left_rt),
                    lambda rows: rows == [("edge", left_version, "PENDING_DELETION")],
                    timeout_s=120.0)
    assert on_left == [("edge", left_version, "PENDING_DELETION")], (
        f"ListRuntimeAliases on the old runtime: {on_left!r}")
    kept = core.get_runtime_version(RuntimeName=left_rt, Name="5.0")["State"]
    assert kept == "ACTIVE", f"the old runtime's version reads {kept!r} once the alias left it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
