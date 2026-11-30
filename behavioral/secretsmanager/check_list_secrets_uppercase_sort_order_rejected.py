"""list-secrets-uppercase-sort-order-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-secrets-uppercase-sort-order-rejected"
GROUP = "sort-order"
SERVICES = ["secretsmanager"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _forget(sm, secret_id: str):
    def undo() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _names_sorted(sm, prefix: str, order: str) -> list[str]:
    """Every secret whose name starts with ``prefix``, in the order ListSecrets returns by name."""
    names: list[str] = []
    kwargs = {"Filters": [{"Key": "name", "Values": [prefix]}], "SortBy": "name", "SortOrder": order}
    while True:
        page = sm.list_secrets(**kwargs)
        names.extend(s["Name"] for s in page["SecretList"])
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


def _until_listed(sm, prefix: str, order: str, want: set[str]) -> list[str]:
    """Poll the listing until it holds exactly ``want``; the index is eventually consistent."""
    seen: list[str] = []
    for attempt in range(10):
        seen = _names_sorted(sm, prefix, order)
        if set(seen) == want:
            return seen
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"ListSecrets never listed exactly {sorted(want)!r}; last saw {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSecrets sorts by the lowercase SortOrder values asc and desc and refuses the uppercase
    spelling ASC against its enum rather than folding its case.
    """
    sm = ctx.client("secretsmanager")
    prefix = ctx.unique_name("sim2real-sortorder-")
    owner_tag = [{"Key": "sim2real", "Value": CHECK}]

    created = []
    for suffix in ("-alpha", "-bravo"):
        arn = sm.create_secret(Name=prefix + suffix, SecretString=suffix, Tags=owner_tag)["ARN"]
        ctx.on_cleanup(_forget(sm, arn))
        created.append(prefix + suffix)

    ascending = _until_listed(sm, prefix, "asc", set(created))
    assert ascending == created, f"SortOrder asc by name returned {ascending!r}, expected {created!r}"
    descending = _until_listed(sm, prefix, "desc", set(created))
    assert descending == created[::-1], (
        f"SortOrder desc by name returned {descending!r}, expected {created[::-1]!r}"
    )

    got = _refusal(lambda: sm.list_secrets(
        Filters=[{"Key": "name", "Values": [prefix]}], SortBy="name", SortOrder="ASC"
    ))
    want = (
        "ValidationException",
        "1 validation error detected: Value 'ASC' at 'sortOrder' failed to satisfy constraint: "
        "Member must satisfy enum value set: [desc, asc]",
    )
    assert got == want, f"SortOrder 'ASC' gave {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
