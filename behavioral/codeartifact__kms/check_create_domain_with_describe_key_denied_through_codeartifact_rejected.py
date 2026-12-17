"""create-domain-with-describe-key-denied-through-codeartifact-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-describe-key-denied-through-codeartifact-rejected"
GROUP = "key-policy"
SERVICES = ["codeartifact", "kms"]

_KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """The ``(code, message)`` that ``call`` fails with; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_domain(ca, domain: str, budget_s: float = 90.0) -> None:
    """Delete ``domain`` and wait until it no longer describes, so the key outlives it."""
    _teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain!r} still describes {budget_s}s after DeleteDomain")
        time.sleep(2)


def _grant_count(kms, key_id: str) -> int:
    """How many grants the key holds, over every page."""
    return sum(len(page["Grants"]) for page in kms.get_paginator("list_grants").paginate(KeyId=key_id))


def _deny_describe_via_codeartifact(policy: dict, partition: str, account: str, region: str) -> dict:
    """``policy`` with one added statement refusing kms:DescribeKey asked for by CodeArtifact."""
    statement = {
        "Sid": "RefuseKeyDetailsToCodeArtifact",
        "Effect": "Deny",
        "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
        "Action": "kms:DescribeKey",
        "Resource": "*",
        "Condition": {"StringEquals": {"kms:ViaService": f"codeartifact.{region}.amazonaws.com"}},
    }
    return {**policy, "Statement": [*policy["Statement"], statement]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CodeArtifact reads the key's details on the caller's behalf: a key policy refusing
    kms:DescribeKey through CodeArtifact fails CreateDomain with AccessDeniedException and leaves no
    domain or grant, and once the statement is removed the same request creates the domain.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-dk-").lower()

    made = kms.create_key(
        Description="sim2real-xsvc key whose details CodeArtifact may not read",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = made["KeyId"], made["Arn"]
    partition = key_arn.split(":")[1]
    assert re.fullmatch(_KEY_ID, key_id), f"CreateKey returned KeyId {key_id!r}, not a key UUID"
    assert key_arn == f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    default_policy = kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"]
    restricted = _deny_describe_via_codeartifact(
        json.loads(default_policy), partition, ctx.account, ctx.region)
    kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=json.dumps(restricted))
    sids = [s.get("Sid") for s in json.loads(
        kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"])["Statement"]]
    assert "RefuseKeyDetailsToCodeArtifact" in sids, f"the stored key policy holds statements {sids!r}"

    # The caller's own DescribeKey is not routed through CodeArtifact, so it still answers.
    own_read = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    assert (own_read["Arn"], own_read["KeyState"]) == (key_arn, "Enabled"), (
        f"a direct DescribeKey read {own_read['Arn'] == key_arn!r} / {own_read['KeyState']!r}"
    )

    def create():
        return ca.create_domain(
            domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]
        )["domain"]

    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    code, message = _refused(create)
    # CodeArtifact relays the KMS refusal, which ends with a request id no API returns.
    head = (
        f"User: {caller_arn} is not authorized to perform: kms:DescribeKey on resource: {key_arn} "
        "with an explicit deny in a resource-based policy (Service: AWSKMS; Status Code: 400; "
        "Error Code: AccessDeniedException; Request ID: "
    )
    assert code == "AccessDeniedException", f"CreateDomain under the denying policy answered {code!r}"
    assert message.startswith(head) and message.endswith("; Proxy: null)"), (
        f"CreateDomain under the denying policy answered the message {message!r}"
    )

    missing = _refused(lambda: ca.describe_domain(domain=domain))
    assert missing == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    ), f"DescribeDomain after the refused create answered {missing!r}"
    held = _grant_count(kms, key_id)
    assert held == 0, f"the key holds {held} grant(s) after the refused create, expected none"

    kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=default_policy)
    domain_desc = None
    for attempt in range(8):
        # PutKeyPolicy takes a short while to reach every KMS host.
        try:
            domain_desc = create()
            created_at = time.monotonic()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert domain_desc is not None, "CreateDomain never succeeded once the key policy was restored"
    assert (domain_desc["name"], domain_desc["encryptionKey"], domain_desc["status"]) == (
        domain, key_arn, "Active"
    ), (
        f"the restored create returned name={domain_desc['name']!r}, "
        f"encryptionKey={domain_desc['encryptionKey']!r}, status={domain_desc['status']!r}"
    )
    read_back = ca.describe_domain(domain=domain)["domain"]
    assert read_back["encryptionKey"] == key_arn, (
        f"DescribeDomain reported encryptionKey {read_back['encryptionKey']!r}, expected {key_arn!r}"
    )
    deadline = time.monotonic() + 60.0
    while True:
        held = _grant_count(kms, key_id)
        if held == 1:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the key holds {held} grant(s) once the domain exists, expected one")
        time.sleep(2)
    # The accepted create's grant arrived after this run's lag; holding the count at exactly one for
    # three times that lag (at least 10 s) shows the refused create, which came earlier, adds none late.
    window_s = max(3 * (time.monotonic() - created_at), 10.0)
    hold_until = time.monotonic() + window_s
    while time.monotonic() < hold_until:
        time.sleep(2)
        held = _grant_count(kms, key_id)
        assert held == 1, f"the key holds {held} grant(s) within {window_s:.0f}s of the domain's grant"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
