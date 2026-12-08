"""deploy-connect-vocabulary-on-unknown-instance-rejected-beside-a-working-twin."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-connect-vocabulary-on-unknown-instance-rejected-beside-a-working-twin"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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

# A header row and one term; TAB-separated fields, LF line ends.
_TERMS = "Phrase\tIPA\tSoundsLike\tDisplayAs\n" "Marrowind-Atlas\t\t\tMarrowind Atlas\n"
_STACK_WAIT_S = 900.0  # an instance plus a vocabulary that must build before it is ACTIVE
# Connect InstanceId and VocabularyId (model: strings of 1-100 and 1-500) are lowercase UUIDs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_REFUSED = (
    "Unknown Instance Id (Service: Connect; Operation: CreateVocabulary; Status Code: 400; "
    "Error Code: InvalidRequestException; Request ID: <id>)",
    "InvalidRequest",
)


def _center(alias):
    """An instance with calls off."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Center": {"Type": "AWS::Connect::Instance", "Properties": {
            "IdentityManagementType": "CONNECT_MANAGED",
            "InstanceAlias": alias,
            "Attributes": {"InboundCalls": False, "OutboundCalls": False},
        }}},
        "Outputs": {"CenterId": {"Value": {"Fn::GetAtt": ["Center", "Id"]}}},
    })


def _lexicon(instance_id, name):
    """A stack holding one en-US vocabulary on ``instance_id``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Lexicon": {"Type": "AWS::Connect::Vocabulary", "Properties": {
            "InstanceId": instance_id, "VocabularyName": name,
            "LanguageCode": "en-US", "Content": _TERMS,
        }}},
        "Outputs": {"LexiconId": {"Value": {"Fn::GetAtt": ["Lexicon", "VocabularyId"]}}},
    })


def _named(connect, instance_id, name):
    """``(Id, State)`` of every SearchVocabularies summary on the instance named exactly ``name``."""
    rows = paginate(connect, "search_vocabularies", "VocabularySummaryList",
                    InstanceId=instance_id, NameStartsWith=name)
    return [(r["Id"], r["State"]) for r in rows if r["Name"] == name]


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Connect vocabulary on an instance id that does not exist rolls back.

    Connect refuses the instance and holds no such vocabulary, while the same template on a real
    instance deploys and reads back ACTIVE.
    """
    cf = ctx.client("cloudformation")
    connect = ctx.client("connect")
    lexicon = ctx.unique_name("sim2real-lexicon-")
    nowhere = str(uuid.uuid4())

    center_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfvocnx-center-"),
                             _center(ctx.unique_name("sim2real-cfvocnx-")))
    status = wait_stack(cf, center_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"instance stack ended {status!r}: {decisive_rows(stack_events(cf, center_id))!r}"
    )
    instance_id = stack_outputs(cf, center_id)["CenterId"]
    assert _UUID.fullmatch(instance_id), f"GetAtt Id is not a UUID ({len(instance_id)} chars)"

    # The twin and the refused stack differ only in InstanceId.
    twin_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfvocnx-twin-"),
                           _lexicon(instance_id, lexicon))
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfvocnx-bad-"),
                          _lexicon(nowhere, lexicon))
    status = wait_stack(cf, twin_id, timeout_s=_STACK_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"twin stack ended {status!r}: {decisive_rows(stack_events(cf, twin_id))!r}"
    )
    twin_vocab = stack_outputs(cf, twin_id)["LexiconId"]
    assert _UUID.fullmatch(twin_vocab), f"GetAtt VocabularyId is not a UUID ({len(twin_vocab)} chars)"
    twin = connect.describe_vocabulary(InstanceId=instance_id, VocabularyId=twin_vocab)
    got = {k: twin["Vocabulary"].get(k) for k in ("Name", "Content", "State")}
    assert got == {"Name": lexicon, "Content": _TERMS, "State": "ACTIVE"}, f"twin reads {got!r}"

    status = wait_stack(cf, bad_id, timeout_s=_STACK_WAIT_S)
    assert status == "ROLLBACK_COMPLETE", f"unknown-instance stack ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Lexicon")
    got = handler_reason(reason, ctx.account, nowhere, lexicon)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # No vocabulary landed anywhere: the real instance holds only the twin under that name, and
    # Connect refuses the unknown instance on the read as on the create.
    listed = until(lambda: _named(connect, instance_id, lexicon), bool)
    assert listed == [(twin_vocab, "ACTIVE")], f"vocabularies named {lexicon!r}: {listed!r}"
    expect_error(
        lambda: connect.search_vocabularies(InstanceId=nowhere, NameStartsWith=lexicon),
        "InvalidRequestException", "Unknown Instance Id",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
