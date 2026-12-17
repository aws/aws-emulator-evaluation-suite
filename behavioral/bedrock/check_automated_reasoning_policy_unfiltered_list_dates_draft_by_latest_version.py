"""automated-reasoning-policy-unfiltered-list-dates-draft-by-latest-version."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-reasoning-policy-unfiltered-list-dates-draft-by-latest-version"
GROUP = "read-consistency"
SERVICES = ["bedrock"]

_SHARED = ("policyArn", "policyId", "name", "description", "version", "createdAt", "updatedAt")


def _delete_policy(bedrock, arn: str) -> None:
    try:
        bedrock.delete_automated_reasoning_policy(policyArn=arn, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _summaries(bedrock, **scope) -> list:
    items, token = [], None
    while True:
        kwargs = dict(scope, maxResults=20)
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_automated_reasoning_policies(**kwargs)
        items += page["automatedReasoningPolicySummaries"]
        token = page.get("nextToken")
        if not token:
            return items


def _row_matching(bedrock, arn: str, fields: tuple, **scope) -> tuple:
    """Poll until the listing's one row for ``arn`` agrees with GetAutomatedReasoningPolicy on
    ``fields``; return (row, read)."""
    deadline = time.monotonic() + 60.0
    while True:
        read = bedrock.get_automated_reasoning_policy(policyArn=arn)
        rows = [s for s in _summaries(bedrock, **scope) if s["policyArn"] == arn]
        want = {k: read.get(k) for k in fields}
        if len(rows) == 1 and {k: rows[0].get(k) for k in fields} == want:
            return rows[0], read
        if time.monotonic() > deadline:
            got = [{k: r.get(k) for k in fields} for r in rows]
            raise AssertionError(f"the listed row never matched the read {want!r}: {got!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DRAFT lists as GetAutomatedReasoningPolicy reads it; once a version exists the
    unfiltered listing dates the DRAFT by that version, while the ARN-scoped listing and each
    read keep their own updatedAt.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-arlist-")
    definition = {"version": "1", "types": [], "rules": [], "variables": []}

    created = bedrock.create_automated_reasoning_policy(
        name=name, description="Draft before its first update.", policyDefinition=definition,
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    base = created["policyArn"]
    ctx.on_cleanup(lambda a=base: _delete_policy(bedrock, a))

    definition["variables"] = [
        {"name": "isMember", "type": "BOOL", "description": "Whether the caller is a member."}
    ]
    updated = bedrock.update_automated_reasoning_policy(
        policyArn=base, policyDefinition=definition, description="Draft after its update."
    )
    row, draft = _row_matching(bedrock, base, _SHARED)
    assert (draft["version"], draft["description"]) == ("DRAFT", "Draft after its update."), (
        f"the draft read back as {(draft['version'], draft['description'])!r}"
    )
    assert row["policyId"] == base.rsplit("/", 1)[-1], (
        f"listed policyId {row['policyId']!r} is not the id the policy ARN ends in"
    )

    made = bedrock.create_automated_reasoning_policy_version(
        policyArn=base, lastUpdatedDefinitionHash=updated["definitionHash"],
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    version_arn = made["policyArn"]
    assert version_arn == f"{base}:1", f"version ARN {version_arn!r} is not the policy ARN + ':1'"

    scoped = sorted((s["policyArn"], s["version"]) for s in _summaries(bedrock, policyArn=base))
    assert scoped == [(base, "DRAFT"), (version_arn, "1")], (
        f"the ARN-scoped listing held {scoped!r}, expected the DRAFT and version 1"
    )
    _, version = _row_matching(bedrock, version_arn, _SHARED, policyArn=base)
    assert version["createdAt"] == made["createdAt"] == version["updatedAt"], (
        f"version 1 read createdAt {version['createdAt']!r}, updatedAt {version['updatedAt']!r}"
    )
    _, scoped_draft = _row_matching(bedrock, base, _SHARED, policyArn=base)
    assert scoped_draft["updatedAt"] == draft["updatedAt"], (
        f"creating a version moved the DRAFT's read updatedAt to {scoped_draft['updatedAt']!r}"
    )

    others = tuple(k for k in _SHARED if k != "updatedAt")
    deadline = time.monotonic() + 60.0
    while True:
        listed, _ = _row_matching(bedrock, base, others)
        if listed["updatedAt"] == made["createdAt"] or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert draft["updatedAt"] != made["createdAt"], (
        f"the DRAFT read's updatedAt {draft['updatedAt']!r} equals version 1's createdAt"
    )
    assert listed["updatedAt"] == made["createdAt"], (
        f"the unfiltered DRAFT row lists updatedAt {listed['updatedAt']!r}; expected version 1's "
        f"createdAt {made['createdAt']!r}, not the read's {draft['updatedAt']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
