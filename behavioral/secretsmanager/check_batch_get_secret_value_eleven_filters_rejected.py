"""batch-get-secret-value-eleven-filters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-eleven-filters-rejected"
GROUP = "validation"
SERVICES = ["secretsmanager"]


def _drop_secret(sm, secret_id: str) -> None:
    try:
        sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _served(sm, filters) -> list[tuple[str, str]]:
    """Every (Name, SecretString) the filtered batch serves, across all pages."""
    names: list[tuple[str, str]] = []
    token = None
    while True:
        kwargs = {"Filters": filters}
        if token:
            kwargs["NextToken"] = token
        page = sm.batch_get_secret_value(**kwargs)
        names.extend((v["Name"], v["SecretString"]) for v in page["SecretValues"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """BatchGetSecretValue ANDs up to ten Filters and serves the one secret matching all of them,
    while an eleventh filter refuses the whole request.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-smflt-")
    marker = name.replace("sim2real-", "mark-")
    sm.create_secret(
        Name=name,
        Description=f"{marker} filtered secret",
        SecretString="served-by-ten-filters",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": marker, "Value": f"{marker}-tv"}],
    )
    ctx.on_cleanup(lambda: _drop_secret(sm, name))

    ten = [
        {"Key": "tag-key", "Values": ["sim2real"]},
        {"Key": "tag-value", "Values": [CHECK]},
        {"Key": "name", "Values": [name]},
        {"Key": "name", "Values": [name[:-4]]},
        {"Key": "description", "Values": [marker]},
        {"Key": "description", "Values": [f"{marker} filtered"]},
        {"Key": "tag-key", "Values": [marker]},
        {"Key": "tag-value", "Values": [f"{marker}-tv"]},
        {"Key": "all", "Values": [marker]},
        {"Key": "all", "Values": [name]},
    ]
    # The filter index is eventually consistent with CreateSecret: poll until the secret is served.
    served: list[tuple[str, str]] = []
    for attempt in range(30):
        served = _served(sm, ten)
        if served:
            break
        time.sleep(min(2 ** attempt, 5))
    want = [(name, "served-by-ten-filters")]
    assert served == want, (
        f"ten matching filters must serve exactly the one secret and its value, got {len(served)} value(s)"
    )

    narrowed = ten[:7] + ten[8:] + [{"Key": "tag-value", "Values": ["!" + f"{marker}-tv"]}]
    excluded = _served(sm, narrowed)
    assert excluded == [], f"a negated tag-value filter must exclude the secret, got {len(excluded)} name(s)"

    eleven = ten + [{"Key": "name", "Values": [name[:-2]]}]
    got = _refused(lambda: sm.batch_get_secret_value(Filters=eleven))
    # The message quotes the filter list as text, cut at 64 characters.
    listed = "[" + ", ".join(f"Filter(key={f['Key']}, values=[{', '.join(f['Values'])}])" for f in eleven) + "]"
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{listed[:64]} ...' at 'filters' failed to satisfy constraint: "
        "Member must have length less than or equal to 10",
    )
    assert got == expected, f"eleven filters must be refused as {expected!r}, got {got!r}"

    again = _served(sm, ten)
    assert again == want, f"after the refusal ten filters must still serve the secret, got {len(again)} name(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
