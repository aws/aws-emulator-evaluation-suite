"""deploy-connect-prompt-security-profile-and-hierarchy-groups-read-back-then-dropped."""
from __future__ import annotations

import json
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-prompt-security-profile-and-hierarchy-groups-read-back-then-dropped"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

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


# ---- Check-specific: the template, then run(). ----

_PERMISSIONS = ["BasicAgentAccess", "OutboundCallAccess"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mulaw_wav(seconds: int) -> bytes:
    """A mono 8 kHz G.711 mu-law WAV of digital silence (0xFF), the format a prompt plays."""
    data = b"\xff" * (8000 * seconds)
    fmt = struct.pack("<HHIIHHH", 7, 1, 8000, 8000, 1, 8, 0)
    fact = struct.pack("<I", len(data))
    body = (b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt
            + b"fact" + struct.pack("<I", len(fact)) + fact
            + b"data" + struct.pack("<I", len(data)) + data)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; an answer instead fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _template(n, s3_uri, with_children=True):
    """An instance, a two-level structure and parent group, plus the three dropped children."""
    instance_arn = {"Fn::GetAtt": ["Instance", "Arn"]}
    resources = {
        "Instance": {"Type": "AWS::Connect::Instance", "Properties": {
            "InstanceAlias": n["alias"],
            "IdentityManagementType": "CONNECT_MANAGED",
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }},
        "Levels": {"Type": "AWS::Connect::UserHierarchyStructure", "Properties": {
            "InstanceArn": instance_arn,
            "UserHierarchyStructure": {"LevelOne": {"Name": "region-tier"},
                                       "LevelTwo": {"Name": "site-tier"}},
        }},
        "TopGroup": {"Type": "AWS::Connect::UserHierarchyGroup", "DependsOn": "Levels",
                     "Properties": {
                         "InstanceArn": instance_arn, "Name": n["top"],
                         "Tags": [{"Key": "tier", "Value": "one"}],
                     }},
    }
    outputs = {
        "InstanceArn": {"Value": instance_arn},
        "TopRef": {"Value": {"Ref": "TopGroup"}},
        "TopArn": {"Value": {"Fn::GetAtt": ["TopGroup", "UserHierarchyGroupArn"]}},
    }
    if with_children:
        resources.update({
            "SiteGroup": {"Type": "AWS::Connect::UserHierarchyGroup", "Properties": {
                "InstanceArn": instance_arn, "Name": n["site"],
                "ParentGroupArn": {"Fn::GetAtt": ["TopGroup", "UserHierarchyGroupArn"]},
                "Tags": [{"Key": "tier", "Value": "two"}],
            }},
            "Profile": {"Type": "AWS::Connect::SecurityProfile", "Properties": {
                "InstanceArn": instance_arn, "SecurityProfileName": n["profile"],
                "Description": "agents who may place outbound calls",
                "Permissions": _PERMISSIONS,
                "Tags": [{"Key": "team", "Value": "outbound"}],
            }},
            "Greeting": {"Type": "AWS::Connect::Prompt", "Properties": {
                "InstanceArn": instance_arn, "Name": n["prompt"],
                "Description": "one second of silence", "S3Uri": s3_uri,
                "Tags": [{"Key": "media", "Value": "greeting"}],
            }},
        })
        outputs.update({
            "SiteRef": {"Value": {"Ref": "SiteGroup"}},
            "SiteArn": {"Value": {"Fn::GetAtt": ["SiteGroup", "UserHierarchyGroupArn"]}},
            "ProfileRef": {"Value": {"Ref": "Profile"}},
            "ProfileArn": {"Value": {"Fn::GetAtt": ["Profile", "SecurityProfileArn"]}},
            "ProfileRegion": {"Value": {"Fn::GetAtt": ["Profile", "LastModifiedRegion"]}},
            "PromptRef": {"Value": {"Ref": "Greeting"}},
            "PromptArn": {"Value": {"Fn::GetAtt": ["Greeting", "PromptArn"]}},
        })
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _own_tags(tag_map):
    """The tags a customer set: CloudFormation's reserved ``aws:`` keys left out."""
    return {k: v for k, v in (tag_map or {}).items() if not k.startswith("aws:")}


def _named(rows, name):
    return [(r["Id"], r["Arn"]) for r in rows if r.get("Name") == name]


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _shaped(value, pattern, what):
    """``value`` once it wholly matches ``pattern``; a malformed id or ARN fails where captured."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} {value!r} does not match {pattern!r}"
    )
    return value


def _without_ids(message, **ids):
    """``message`` with each run-minted id or ARN replaced by ``<key>``, the longest first."""
    for key, value in sorted(ids.items(), key=lambda kv: len(kv[1]), reverse=True):
        message = message.replace(value, f"<{key}>")
    return message


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Connect prompt, security profile and two-level hierarchy groups from a stack read back exactly.

    Dropping them in an update leaves each one's own not-found while the instance still answers.
    """
    cfn = ctx.client("cloudformation")
    connect = ctx.client("connect")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-cfncx-rb-")
    n = {
        "alias": ctx.unique_name("sim2real-cfncx-"),
        "top": ctx.unique_name("west-"),
        "site": ctx.unique_name("portland-"),
        "profile": ctx.unique_name("outbound-agents-"),
        "prompt": ctx.unique_name("hold-silence-"),
    }

    bucket = ctx.unique_name("sim2real-cfncx-wav-")
    where = ({} if ctx.region == "us-east-1"
             else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}})
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="greeting.wav", Body=_mulaw_wav(1),
                  ContentType="audio/wav")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="greeting.wav"),
                             "NoSuchBucket"))
    s3_uri = f"s3://{bucket}/greeting.wav"

    stack_id = create_stack(ctx, cfn, stack, _template(n, s3_uri))
    status = wait_stack(cfn, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cfn, stack_id))!r}"
    )
    out = stack_outputs(cfn, stack_id)
    instance_arn = _shaped(
        out["InstanceArn"],
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{_UUID}",
        "GetAtt Instance.Arn",
    )
    instance_id = instance_arn.rsplit("/", 1)[1]
    child_arn = re.escape(instance_arn) + "/{kind}/{id}"
    listed_instances = [i["Arn"] for i in paginate(connect, "list_instances",
                                                   "InstanceSummaryList")
                        if i.get("InstanceAlias") == n["alias"]]
    assert listed_instances == [out["InstanceArn"]], (
        f"ListInstances by alias {listed_instances!r}; GetAtt Arn {out['InstanceArn']!r}"
    )

    # Security profile: Ref and GetAtt against ListSecurityProfiles, then its own read.
    profiles = until(lambda: _named(paginate(connect, "list_security_profiles",
                                             "SecurityProfileSummaryList",
                                             InstanceId=instance_id), n["profile"]), bool)
    assert [arn for _, arn in profiles] == [out["ProfileArn"]], (
        f"ListSecurityProfiles named {n['profile']!r}: {profiles!r}; outputs {out!r}"
    )
    profile_id = _shaped(profiles[0][0], _UUID, "ListSecurityProfiles Id")
    _shaped(out["ProfileArn"], child_arn.format(kind="security-profile", id=profile_id),
            "GetAtt Profile.SecurityProfileArn")
    assert out["ProfileRef"] == out["ProfileArn"], f"Profile Ref {out['ProfileRef']!r}"
    profile = connect.describe_security_profile(InstanceId=instance_id,
                                                SecurityProfileId=profile_id)["SecurityProfile"]
    got = (profile["Id"], profile["Arn"], profile["SecurityProfileName"],
           profile.get("Description"), _own_tags(profile.get("Tags")),
           profile.get("LastModifiedRegion"))
    want = (profile_id, out["ProfileArn"], n["profile"], "agents who may place outbound calls",
            {"team": "outbound", "sim2real": stack}, out["ProfileRegion"])
    assert got == want, f"DescribeSecurityProfile {got!r}, expected {want!r}"
    assert out["ProfileRegion"] == ctx.region, f"GetAtt LastModifiedRegion {out!r}"
    granted = sorted(paginate(connect, "list_security_profile_permissions", "Permissions",
                              InstanceId=instance_id, SecurityProfileId=profile_id))
    assert granted == sorted(_PERMISSIONS), f"ListSecurityProfilePermissions {granted!r}"

    # Hierarchy groups: the child sits on level two under the parent the template named.
    groups = until(lambda: [r for r in paginate(connect, "list_user_hierarchy_groups",
                                                "UserHierarchyGroupSummaryList",
                                                InstanceId=instance_id)
                            if r.get("Name") in (n["top"], n["site"])],
                   lambda rows: len(rows) == 2)
    by_name = {r["Name"]: (r["Id"], r["Arn"]) for r in groups}
    assert (by_name[n["top"]][1], by_name[n["site"]][1]) == (out["TopArn"], out["SiteArn"]), (
        f"ListUserHierarchyGroups {by_name!r}; outputs {out!r}"
    )
    assert (out["TopRef"], out["SiteRef"]) == (out["TopArn"], out["SiteArn"]), (
        f"group Ref values {out!r}"
    )
    top_id = _shaped(by_name[n["top"]][0], _UUID, "ListUserHierarchyGroups Id (level one)")
    site_id = _shaped(by_name[n["site"]][0], _UUID, "ListUserHierarchyGroups Id (level two)")
    _shaped(out["TopArn"], child_arn.format(kind="agent-group", id=top_id),
            "GetAtt TopGroup.UserHierarchyGroupArn")
    _shaped(out["SiteArn"], child_arn.format(kind="agent-group", id=site_id),
            "GetAtt SiteGroup.UserHierarchyGroupArn")
    top = connect.describe_user_hierarchy_group(InstanceId=instance_id,
                                                HierarchyGroupId=top_id)["HierarchyGroup"]
    site = connect.describe_user_hierarchy_group(InstanceId=instance_id,
                                                 HierarchyGroupId=site_id)["HierarchyGroup"]
    path = site.get("HierarchyPath", {})
    got = (top["Arn"], top["Name"], top["LevelId"], _own_tags(top.get("Tags")),
           site["Arn"], site["Name"], site["LevelId"], _own_tags(site.get("Tags")),
           path.get("LevelOne", {}).get("Arn"), path.get("LevelTwo", {}).get("Arn"))
    want = (out["TopArn"], n["top"], "1", {"tier": "one", "sim2real": stack},
            out["SiteArn"], n["site"], "2", {"tier": "two", "sim2real": stack},
            out["TopArn"], out["SiteArn"])
    assert got == want, f"DescribeUserHierarchyGroup {got!r}, expected {want!r}"

    # Prompt: Ref and GetAtt against ListPrompts, then DescribePrompt.
    prompts = until(lambda: _named(paginate(connect, "list_prompts", "PromptSummaryList",
                                            InstanceId=instance_id), n["prompt"]), bool)
    assert [arn for _, arn in prompts] == [out["PromptArn"]], (
        f"ListPrompts named {n['prompt']!r}: {prompts!r}; outputs {out!r}"
    )
    assert out["PromptRef"] == out["PromptArn"], f"Prompt Ref {out['PromptRef']!r}"
    prompt_id = _shaped(prompts[0][0], _UUID, "ListPrompts Id")
    _shaped(out["PromptArn"], child_arn.format(kind="prompt", id=prompt_id),
            "GetAtt Greeting.PromptArn")
    prompt = connect.describe_prompt(InstanceId=instance_id, PromptId=prompt_id)["Prompt"]
    got = (prompt["PromptId"], prompt["PromptARN"], prompt["Name"], prompt.get("Description"),
           _own_tags(prompt.get("Tags")))
    want = (prompt_id, out["PromptArn"], n["prompt"], "one second of silence",
            {"media": "greeting", "sim2real": stack})
    assert got == want, f"DescribePrompt {got!r}, expected {want!r}"

    # Children first: an update drops the prompt, the profile and the level-two group.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(n, s3_uri, with_children=False))
    status = wait_stack(cfn, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"child-dropping update ended {status!r}"
    until_raises(lambda: connect.describe_prompt(InstanceId=instance_id, PromptId=prompt_id))
    until_raises(lambda: connect.describe_security_profile(
        InstanceId=instance_id, SecurityProfileId=profile_id))
    until_raises(lambda: connect.describe_user_hierarchy_group(
        InstanceId=instance_id, HierarchyGroupId=site_id))
    minted = {"instance": instance_id, "prompt": prompt_id, "profile": profile_id,
              "site": site_id, "site-arn": out["SiteArn"]}

    def gone(fn):
        code, message = _refusal(fn)
        return code, _without_ids(message or "", **minted)

    gone_prompt = gone(lambda: connect.describe_prompt(InstanceId=instance_id,
                                                       PromptId=prompt_id))
    gone_profile = gone(lambda: connect.describe_security_profile(
        InstanceId=instance_id, SecurityProfileId=profile_id))
    gone_site = gone(lambda: connect.describe_user_hierarchy_group(
        InstanceId=instance_id, HierarchyGroupId=site_id))
    assert gone_prompt == ("ResourceNotFoundException", "Prompt not found: <prompt>"), (
        f"DescribePrompt after the update: {gone_prompt!r}"
    )
    assert gone_profile == ("ResourceNotFoundException",
                            "Security Profile '<profile>' was not found in instance "
                            "'<instance>'."), (
        f"DescribeSecurityProfile after the update: {gone_profile!r}"
    )
    # The group read answers with the dropped group's ARN, not the id it was asked for.
    assert gone_site == ("ResourceNotFoundException",
                         "User hierarchy group not found: <site-arn>"), (
        f"DescribeUserHierarchyGroup after the update: {gone_site!r}"
    )
    kept = connect.describe_user_hierarchy_group(InstanceId=instance_id,
                                                 HierarchyGroupId=top_id)["HierarchyGroup"]
    assert (kept["Arn"], kept["Name"]) == (out["TopArn"], n["top"]), f"parent reads {kept!r}"

    delete_stack(cfn, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id))
    gone_instance = gone(lambda: connect.describe_instance(InstanceId=instance_id))
    assert gone_instance == ("ResourceNotFoundException", "Instance <instance> not found"), (
        f"DescribeInstance after the stack delete: {gone_instance!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
