"""deploy-connect-vocabulary-round-trip-tag-update-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-vocabulary-round-trip-tag-update-then-child-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "connect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack delete deadline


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

# Header row plus two terms; fields are TAB-separated and rows end in LF, as Connect requires.
_TERMS = (
    "Phrase\tIPA\tSoundsLike\tDisplayAs\n"
    "Quillborne-Ledger\t\t\tQuillborne Ledger\n"
    "Vantrell\t\t\t\n"
)
_STACK_WAIT_S = 900.0  # an instance plus a vocabulary that must build before it is ACTIVE
# Connect InstanceId and VocabularyId (model: strings of 1-100 and 1-500) are lowercase UUIDs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _template(alias, lexicon, label, with_lexicon=True):
    """An inbound-and-outbound-off instance, optionally with one en-US vocabulary on it."""
    resources = {"Center": {"Type": "AWS::Connect::Instance", "Properties": {
        "IdentityManagementType": "CONNECT_MANAGED",
        "InstanceAlias": alias,
        "Attributes": {"InboundCalls": False, "OutboundCalls": False},
    }}}
    outputs = {"CenterId": {"Value": {"Fn::GetAtt": ["Center", "Id"]}}}
    if with_lexicon:
        resources["Lexicon"] = {"Type": "AWS::Connect::Vocabulary", "Properties": {
            "InstanceId": {"Fn::GetAtt": ["Center", "Id"]},
            "VocabularyName": lexicon,
            "LanguageCode": "en-US",
            "Content": _TERMS,
            "Tags": [{"Key": "sim2real-lexicon", "Value": label}],
        }}
        outputs.update({
            "LexiconRef": {"Value": {"Ref": "Lexicon"}},
            "LexiconArn": {"Value": {"Fn::GetAtt": ["Lexicon", "Arn"]}},
            "LexiconId": {"Value": {"Fn::GetAtt": ["Lexicon", "VocabularyId"]}},
            "LexiconState": {"Value": {"Fn::GetAtt": ["Lexicon", "State"]}},
        })
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _named(connect, instance_id, lexicon, **filters):
    """Every SearchVocabularies summary on the instance whose name is exactly ``lexicon``."""
    rows = paginate(connect, "search_vocabularies", "VocabularySummaryList",
                    InstanceId=instance_id, NameStartsWith=lexicon, **filters)
    return [r for r in rows if r["Name"] == lexicon]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect vocabulary reads back through Connect with its template values.

    A tag update keeps the same vocabulary; dropping it leaves no ACTIVE vocabulary of that name
    on the live instance, and the stack delete makes Connect report the instance not found.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    stack = ctx.unique_name("sim2real-cfvoc-rt-")
    alias = ctx.unique_name("sim2real-cfvoc-")
    lexicon = ctx.unique_name("sim2real-lexicon-")

    stack_id = create_stack(ctx, cf, stack, _template(alias, lexicon, "first"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    instance_id, vocab_id = out["CenterId"], out["LexiconId"]
    assert _UUID.fullmatch(instance_id), f"GetAtt Id is not a UUID ({len(instance_id)} chars)"
    assert _UUID.fullmatch(vocab_id), f"GetAtt VocabularyId is not a UUID ({len(vocab_id)} chars)"
    arn = (f"arn:{partition}:connect:{ctx.region}:{ctx.account}:instance/{instance_id}"
           f"/vocabulary/{vocab_id}")
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Lexicon"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert (out["LexiconRef"], out["LexiconArn"], physical) == (arn, arn, arn), (
        f"Ref {out['LexiconRef']!r}, GetAtt Arn {out['LexiconArn']!r}, physical id "
        f"{physical!r}; expected each to be {arn!r}"
    )

    # Ref against an independent listing by the declared name, polled until it settles.
    listed = until(lambda: _named(connect, instance_id, lexicon), bool)
    got_rows = [(r["Id"], r["Arn"], r["LanguageCode"], r["State"]) for r in listed]
    assert got_rows == [(vocab_id, arn, "en-US", "ACTIVE")], f"SearchVocabularies {got_rows!r}"

    vocab = connect.describe_vocabulary(InstanceId=instance_id, VocabularyId=vocab_id)["Vocabulary"]
    seen = {k: vocab.get(k) for k in ("Id", "Arn", "Name", "LanguageCode", "Content", "State")}
    want = {"Id": vocab_id, "Arn": arn, "Name": lexicon, "LanguageCode": "en-US",
            "Content": _TERMS, "State": "ACTIVE"}
    assert seen == want, f"DescribeVocabulary {seen!r}, expected {want!r}"
    assert out["LexiconState"] == vocab["State"], (
        f"GetAtt State {out['LexiconState']!r} != Connect State {vocab['State']!r}"
    )
    # The template's tag plus the stack tag CloudFormation propagates.
    first_tags = {"sim2real": stack, "sim2real-lexicon": "first"}
    assert vocab.get("Tags") == first_tags, f"tags {vocab.get('Tags')!r}, expected {first_tags!r}"

    # Tags update in place: the same vocabulary id carries the new value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(alias, lexicon, "second"))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    assert stack_outputs(cf, stack_id)["LexiconId"] == vocab_id, "tag update replaced the vocabulary"
    retagged = until(
        lambda: connect.describe_vocabulary(
            InstanceId=instance_id, VocabularyId=vocab_id)["Vocabulary"].get("Tags"),
        lambda t: t != first_tags,
    )
    second_tags = {"sim2real": stack, "sim2real-lexicon": "second"}
    assert retagged == second_tags, f"tags after update {retagged!r}, expected {second_tags!r}"

    # The ACTIVE-filtered listing holds the vocabulary before the drop, so its later empty
    # result is a graded absence.
    active = [(r["Id"], r["State"]) for r in _named(connect, instance_id, lexicon, State="ACTIVE")]
    assert active == [(vocab_id, "ACTIVE")], f"ACTIVE vocabularies named {lexicon!r}: {active!r}"

    # Child before parent: the update drops only the vocabulary while the instance stays.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(alias, lexicon, "second", with_lexicon=False))
    status = wait_stack(cf, stack_id, timeout_s=_STACK_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"vocabulary-dropping update ended {status!r}"
    center = connect.describe_instance(InstanceId=instance_id)["Instance"]
    assert center.get("InstanceAlias") == alias, f"instance alias {center.get('InstanceAlias')!r}"
    # Connect finishes a vocabulary delete in the background, so the invariant is that no ACTIVE
    # vocabulary of that name remains on the live instance, whatever the delete's progress.
    active = until(
        lambda: _named(connect, instance_id, lexicon, State="ACTIVE"), lambda rows: not rows,
    )
    assert active == [], f"the dropped vocabulary is still ACTIVE: {active!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: connect.describe_instance(InstanceId=instance_id), timeout_s=300.0)
    gone = ("ResourceNotFoundException", f"Instance {instance_id} not found")
    expect_error(lambda: connect.describe_instance(InstanceId=instance_id), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
