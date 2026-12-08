"""list-lifecycle-policies-tracks-own-policies-through-update-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-lifecycle-policies-tracks-own-policies-through-update-and-delete"
GROUP = "lifecycle-policies"
SERVICES = ["opensearchserverless"]

_POLICY_NAME = re.compile(r"^[a-z][a-z0-9-]{2,31}$")
_POLICY_VERSION = re.compile(r"([0-9a-zA-Z+/]{4})*(([0-9a-zA-Z+/]{2}==)|([0-9a-zA-Z+/]{3}=))?")


def _version(detail: dict, step: str) -> str:
    """The policyVersion a create or update returned, held to the model's base64 shape of 20-36 chars."""
    version = detail.get("policyVersion")
    assert isinstance(version, str) and 20 <= len(version) <= 36 and _POLICY_VERSION.fullmatch(
        version
    ), f"{step} returned a policyVersion that is not a 20-36 character base64 string"
    return version


def _refusal(call) -> tuple[str, str]:
    """The error code and message of a call that must be refused; success raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded where a refusal was expected")


def _name(ctx, stem: str, limit: int = 32) -> str:
    """A unique lowercase name of at most ``limit`` characters."""
    name = ctx.unique_name(stem).lower()
    assert len(name) <= limit, f"generated name {name!r} is longer than {limit}"
    return name


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return min(cap, max(left - 60.0, 20.0)) if left is not None else cap


def _listed(osc, **filters) -> dict:
    """Every retention policy summary a paginated ListLifecyclePolicies returns, keyed by name."""
    seen: dict = {}
    token = None
    for _ in range(50):
        kw = dict(filters, type="retention")
        if token:
            kw["nextToken"] = token
        page = osc.list_lifecycle_policies(**kw)
        for summary in page["lifecyclePolicySummaries"]:
            seen[summary["name"]] = summary
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError("ListLifecyclePolicies kept returning nextToken after 50 pages")


def _until(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListLifecyclePolicies lists each created retention policy with its type, version and
    description, shows an update's new version, and drops a deleted policy, which then reads
    NOT_FOUND and refuses an update, while its sibling stays listed and readable.
    """
    osc = ctx.client("opensearchserverless")
    kept_coll = _name(ctx, "keep", 24)
    gone_coll = _name(ctx, "drop", 24)
    kept = _name(ctx, "sim2real-lckeep-")
    gone = _name(ctx, "sim2real-lcdrop-")
    for n in (kept, gone):
        assert _POLICY_NAME.fullmatch(n), f"generated policy name {n!r} breaks the model pattern"

    kept_doc = {"Rules": [{"ResourceType": "index", "Resource": [f"index/{kept_coll}/events*"],
                           "NoMinIndexRetention": True}]}
    created_kept = osc.create_lifecycle_policy(
        type="retention", name=kept, description="events kept without a minimum",
        policy=json.dumps(kept_doc),
    )["lifecyclePolicyDetail"]
    ctx.on_cleanup(_teardown(lambda: osc.delete_lifecycle_policy(type="retention", name=kept),
                             "ResourceNotFoundException"))

    gone_doc = {"Rules": [{"ResourceType": "index", "Resource": [f"index/{gone_coll}/*"],
                           "MinIndexRetention": "30d"}]}
    created_gone = osc.create_lifecycle_policy(
        type="retention", name=gone, description="thirty day floor",
        policy=json.dumps(gone_doc),
    )["lifecyclePolicyDetail"]
    ctx.on_cleanup(_teardown(lambda: osc.delete_lifecycle_policy(type="retention", name=gone),
                             "ResourceNotFoundException"))
    v_kept = _version(created_kept, "CreateLifecyclePolicy")
    v_gone = _version(created_gone, "CreateLifecyclePolicy")

    both = _until(lambda: _listed(osc), lambda s: kept in s and gone in s,
                  budget_s=_wait_s(ctx, 120.0), what="both new policies in ListLifecyclePolicies")
    for name, version, desc in ((kept, v_kept, "events kept without a minimum"),
                                (gone, v_gone, "thirty day floor")):
        row = both[name]
        assert row["type"] == "retention", f"{name} listed with type {row.get('type')!r}"
        assert row["policyVersion"] == version, (
            f"{name} listed at version {row.get('policyVersion')!r}, create returned {version!r}"
        )
        assert row["description"] == desc, f"{name} listed description {row.get('description')!r}"
        assert isinstance(row["createdDate"], int) and isinstance(row["lastModifiedDate"], int), (
            f"{name} dates are not epoch integers: {row!r}"
        )
        assert row["lastModifiedDate"] >= row["createdDate"], (
            f"{name} was modified before it was created: {row!r}"
        )

    gone_doc["Rules"][0]["MinIndexRetention"] = "45d"
    updated = osc.update_lifecycle_policy(
        type="retention", name=gone, policyVersion=v_gone, description="forty-five day floor",
        policy=json.dumps(gone_doc),
    )["lifecyclePolicyDetail"]
    v_new = _version(updated, "UpdateLifecyclePolicy")
    assert v_new != v_gone, f"update left the policy version at {v_new!r}"

    after = _until(lambda: _listed(osc), lambda s: s.get(gone, {}).get("policyVersion") == v_new,
                   budget_s=_wait_s(ctx, 120.0), what="the updated version in the listing")
    row = after[gone]
    assert row["description"] == "forty-five day floor", (
        f"after the update the listing shows description {row.get('description')!r}"
    )
    assert row["lastModifiedDate"] >= both[gone]["lastModifiedDate"], (
        f"lastModifiedDate went backwards: {both[gone]['lastModifiedDate']} -> "
        f"{row['lastModifiedDate']}"
    )
    assert row["createdDate"] == both[gone]["createdDate"], (
        f"createdDate changed on update: {both[gone]['createdDate']} -> {row['createdDate']}"
    )
    assert after[kept]["policyVersion"] == v_kept, (
        f"the untouched policy moved to version {after[kept].get('policyVersion')!r}"
    )

    osc.delete_lifecycle_policy(type="retention", name=gone)
    final = _until(lambda: _listed(osc), lambda s: gone not in s,
                   budget_s=_wait_s(ctx, 120.0), what="the deleted policy leaving the listing")
    assert kept in final and final[kept]["policyVersion"] == v_kept, (
        f"the sibling policy should stay listed at {v_kept!r}, got {final.get(kept)!r}"
    )

    read = osc.batch_get_lifecycle_policy(identifiers=[
        {"type": "retention", "name": kept}, {"type": "retention", "name": gone},
    ])
    details = read.get("lifecyclePolicyDetails", [])
    assert [(d.get("name"), d.get("policyVersion")) for d in details] == [(kept, v_kept)], (
        f"BatchGetLifecyclePolicy should return only the sibling at its created version, got "
        f"{[(d.get('name'), d.get('policyVersion')) for d in details]!r}"
    )
    errors = read.get("lifecyclePolicyErrorDetails", [])
    expected_errors = [(gone, "NOT_FOUND", "The specified Lifecycle Policy is not found.")]
    got_errors = [(e.get("name"), e.get("errorCode"), e.get("errorMessage")) for e in errors]
    assert got_errors == expected_errors, (
        f"BatchGetLifecyclePolicy per-item errors expected {expected_errors!r}, got {got_errors!r}"
    )

    code, message = _refusal(lambda: osc.update_lifecycle_policy(
        type="retention", name=gone, policyVersion=v_new, description="after delete",
        policy=json.dumps(gone_doc),
    ))
    assert code == "ResourceNotFoundException", (
        f"UpdateLifecyclePolicy on the deleted policy expected ResourceNotFoundException, got {code!r}"
    )
    expected_message = f"Policy with name {gone} and type retention is not found"
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
