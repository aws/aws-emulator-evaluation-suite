"""identity-policy-deny-on-batch-create-memory-records-refuses-whole-batch."""
from __future__ import annotations

import datetime as _dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-policy-deny-on-batch-create-memory-records-refuses-whole-batch"
GROUP = "authorization"
SERVICES = ["bedrock-agentcore", "iam"]

_POLICY = "batch-write-scope"
_SESSION = "batch-writer"
# Codes a freshly minted role session answers with until IAM has caught up with it.
_PROPAGATING = frozenset(
    {"AccessDeniedException", "InvalidClientTokenId", "UnrecognizedClientException"}
)


def _attempt(fn) -> dict:
    """One call's outcome: its result, or the AWS error code and message it raised."""
    try:
        return {"code": None, "message": None, "result": fn()}
    except ClientError as exc:
        err = exc.response["Error"]
        return {"code": err.get("Code"), "message": err.get("Message"), "result": None}


def _wait_for(read, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Read until ``done(value)`` holds and return that value; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _admitted_within(call, *, attempts: int) -> dict:
    """Send ``call`` until it is no longer refused AccessDeniedException, backing off from 2 s."""
    pause = 2.0
    for _ in range(attempts):
        out = _attempt(call)
        if out["code"] != "AccessDeniedException":
            return out
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"still refused AccessDeniedException after {attempts} attempts: {out!r}")


def _settle_memory_delete(control, memory_id: str) -> None:
    """Delete the memory once it leaves a transitional status and wait until it reads as gone."""
    deadline = time.monotonic() + 600
    asked = False
    while time.monotonic() < deadline:
        try:
            status = control.get_memory(memoryId=memory_id)["memory"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "DELETING") and not asked:
            control.delete_memory(memoryId=memory_id)
            asked = True
        time.sleep(2)
    raise AssertionError(f"memory {memory_id} was still readable 600s after its delete")


def _drop_inline_policy(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _writer_role(ctx, iam, label: str) -> tuple[str, str]:
    """A role this account may assume, with no permissions until a policy is put on it."""
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    ctx.on_cleanup(lambda r=role: _drop_inline_policy(iam, r))
    return role, arn


def _put_scope(iam, role: str, memory_arn: str, *, deny_batch_create: bool) -> None:
    statements = [
        {
            "Sid": "WriteAndReadRecords",
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:BatchCreateMemoryRecords",
                "bedrock-agentcore:ListMemoryRecords",
            ],
            "Resource": memory_arn,
        }
    ]
    if deny_batch_create:
        statements.append(
            {
                "Sid": "NoBatchCreate",
                "Effect": "Deny",
                "Action": "bedrock-agentcore:BatchCreateMemoryRecords",
                "Resource": memory_arn,
            }
        )
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_POLICY,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )


def _as_role(ctx, sts, role_arn: str):
    creds = _wait_for(
        lambda: _attempt(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)),
        lambda out: out["code"] is None,
        budget_s=60,
        what=f"assuming the new role {role_arn.rsplit('/', 1)[-1]}",
    )["result"]["Credentials"]
    return ctx.client(
        "bedrock-agentcore",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _records(tag: str, namespace: str) -> list[dict]:
    """Two entries in one batch, each a distinct fact under the same namespace."""
    now = _dt.datetime.now(_dt.timezone.utc)
    return [
        {
            "requestIdentifier": f"{tag}-{n}",
            "namespaces": [namespace],
            "content": {"text": f"fact {n} written by {tag}"},
            "timestamp": now,
        }
        for n in (1, 2)
    ]


def _texts_in(data, memory_id: str, namespace: str) -> set[str]:
    texts: set[str] = set()
    token = None
    for _ in range(10):
        page = data.list_memory_records(
            memoryId=memory_id, namespace=namespace, maxResults=100,
            **({"nextToken": token} if token else {}),
        )
        texts.update(r["content"]["text"] for r in page["memoryRecordSummaries"])
        token = page.get("nextToken")
        if not token:
            return texts
    raise AssertionError(f"ListMemoryRecords under {namespace!r} kept paginating past 10 pages")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An identity-policy Deny on bedrock-agentcore:BatchCreateMemoryRecords refuses the whole batch
    and stores none of its entries, while a twin role without it writes the same batch; dropping
    the Deny lets the identical batch through.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/memory-gateway-fgac.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    memory_name = "sim2realbatchdeny" + "".join(c for c in ctx.unique_name("") if c.isalnum())[:20]
    memory = control.create_memory(
        name=memory_name, eventExpiryDuration=7, tags={"sim2real": CHECK}
    )["memory"]
    memory_id, memory_arn = memory["id"], memory["arn"]
    ctx.on_cleanup(lambda m=memory_id: _settle_memory_delete(control, m))
    assert re.fullmatch(rf"{memory_name}-[a-zA-Z0-9]{{10}}", memory_id), (
        f"the memory id is not its name plus a 10-character suffix ({len(memory_id)} characters)"
    )
    assert memory_arn == (
        f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:memory/{memory_id}"
    ), "the memory ARN is not this Region and account's memory/<id>"
    status = _wait_for(
        lambda: control.get_memory(memoryId=memory_id)["memory"]["status"],
        lambda s: s not in ("CREATING",),
        budget_s=300,
        what=f"memory {memory_id} leaving CREATING",
        pause_s=2.0,
    )
    assert status == "ACTIVE", f"the new memory settled in {status!r}, expected 'ACTIVE'"

    allowed_role, allowed_arn = _writer_role(ctx, iam, "allow")
    denied_role, denied_arn = _writer_role(ctx, iam, "deny")
    _put_scope(iam, allowed_role, memory_arn, deny_batch_create=False)
    _put_scope(iam, denied_role, memory_arn, deny_batch_create=True)
    allowed = _as_role(ctx, sts, allowed_arn)
    denied = _as_role(ctx, sts, denied_arn)

    tenant = "".join(c for c in ctx.unique_name("") if c.isalnum())[-12:]
    twin_ns = f"/batchdeny/{tenant}/twin/"
    denied_ns = f"/batchdeny/{tenant}/denied/"

    # The twin's policy is the denied role's minus the Deny: its batch lands once IAM has its grant.
    twin = _wait_for(
        lambda: _attempt(lambda: allowed.batch_create_memory_records(
            memoryId=memory_id, records=_records("twin", twin_ns)
        )),
        lambda out: out["code"] not in _PROPAGATING,
        budget_s=120,
        what="the allowed role's BatchCreateMemoryRecords grant taking effect",
        pause_s=2.0,
    )
    assert twin["code"] is None, (
        f"the allowed twin's batch was refused {twin['code']!r}: {twin['message']!r}"
    )
    assert twin["result"]["failedRecords"] == [], (
        f"the allowed twin's batch reported failed entries {twin['result']['failedRecords']!r}"
    )
    want_twin = {"fact 1 written by twin", "fact 2 written by twin"}
    _wait_for(
        lambda: _texts_in(data, memory_id, twin_ns),
        lambda seen: seen == want_twin,
        budget_s=60,
        what="the twin's two records listing under its namespace",
    )

    # The Allow in the denied role's policy is live (it lists) before the Deny beside it is graded.
    listed = _wait_for(
        lambda: _attempt(lambda: denied.list_memory_records(
            memoryId=memory_id, namespace=twin_ns, maxResults=100
        )),
        lambda out: out["code"] not in _PROPAGATING,
        budget_s=120,
        what="the denied role's ListMemoryRecords grant taking effect",
    )
    assert listed["code"] is None, (
        f"the denied role was refused the ListMemoryRecords its policy allows: {listed['code']!r}"
    )
    assert {r["content"]["text"] for r in listed["result"]["memoryRecordSummaries"]} == want_twin, (
        "the denied role's list of the twin namespace did not return the twin's two records"
    )

    refused = _attempt(lambda: denied.batch_create_memory_records(
        memoryId=memory_id, records=_records("denied", denied_ns)
    ))
    assert refused["code"] == "AccessDeniedException", (
        f"the batch under an explicit Deny answered {refused['code']!r}, "
        "expected 'AccessDeniedException'"
    )
    deny_text = refused["message"] or ""
    assert (
        deny_text.startswith("User: arn:aws:sts::")
        and " is not authorized to perform: bedrock-agentcore:BatchCreateMemoryRecords "
        "on resource: " in deny_text
        and deny_text.endswith(" with an explicit deny in an identity-based policy")
    ), (
        "the refusal did not name BatchCreateMemoryRecords as refused by an explicit deny in an "
        f"identity-based policy ({len(deny_text)} characters)"
    )

    # A batch the twin writes into the same namespace after the refusal bounds the absence read:
    # once it lists, anything the refused batch had stored before it would list too.
    later = allowed.batch_create_memory_records(
        memoryId=memory_id, records=_records("control", denied_ns)
    )
    assert later["failedRecords"] == [], (
        f"the twin's later batch reported failed entries {later['failedRecords']!r}"
    )
    want_control = {"fact 1 written by control", "fact 2 written by control"}
    stored = _wait_for(
        lambda: _texts_in(data, memory_id, denied_ns),
        lambda seen: want_control <= seen,
        budget_s=60,
        what="the twin's later batch listing under the refused batch's namespace",
    )
    assert stored == want_control, (
        f"beside the twin's later batch the namespace holds {len(stored - want_control)} other "
        f"record(s), stored by the refused batch: {sorted(stored - want_control)!r}"
    )

    _put_scope(iam, denied_role, memory_arn, deny_batch_create=False)
    restored = _admitted_within(
        lambda: denied.batch_create_memory_records(
            memoryId=memory_id, records=_records("denied", denied_ns)
        ),
        attempts=8,
    )
    assert restored["code"] is None, (
        f"the identical batch without the Deny answered {restored['code']!r}: "
        f"{restored['message']!r}"
    )
    assert restored["result"]["failedRecords"] == [], (
        f"the admitted batch reported failed entries {restored['result']['failedRecords']!r}"
    )
    want_after = {"fact 1 written by denied", "fact 2 written by denied"} | want_control
    _wait_for(
        lambda: _texts_in(data, memory_id, denied_ns),
        lambda seen: seen == want_after,
        budget_s=60,
        what="both entries of the admitted batch listing beside the twin's later batch",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
