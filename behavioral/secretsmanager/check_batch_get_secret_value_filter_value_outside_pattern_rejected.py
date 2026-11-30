"""batch-get-secret-value-filter-value-outside-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-filter-value-outside-pattern-rejected"
GROUP = "batch-filter-grammar"
SERVICES = ["secretsmanager"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _values_by_tag_key(sm, key: str) -> dict[str, str]:
    """Secret name to SecretString for every secret BatchGetSecretValue finds under tag key ``key``."""
    found: dict[str, str] = {}
    kwargs = {"Filters": [{"Key": "tag-key", "Values": [key]}]}
    while True:
        page = sm.batch_get_secret_value(**kwargs)
        assert page["Errors"] == [], f"filtered batch read reported errors {page['Errors']!r}"
        for item in page["SecretValues"]:
            found[item["Name"]] = item["SecretString"]
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A tag-key filter value made of the allowed characters selects the tagged secret's value,
    while the same value with a character outside the filter grammar is refused outright.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-batch-grammar-")
    tag_key = ctx.unique_name("sim2real-grammar-key-")
    payload = "batch-grammar-value"

    arn = sm.create_secret(
        Name=name,
        SecretString=payload,
        Description="sim2real batch filter grammar",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": tag_key, "Value": "present"}],
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )

    # The search index is eventually consistent with a create: poll until the secret is found.
    deadline = time.monotonic() + 120
    while True:
        found = _values_by_tag_key(sm, tag_key)
        if name in found or time.monotonic() > deadline:
            break
        time.sleep(3)
    assert found == {name: payload}, (
        f"the tag-key filter found {len(found)} secret(s), expected exactly the tagged one"
    )

    bad_value = tag_key + "#"
    code, message = _refusal(
        lambda: sm.batch_get_secret_value(Filters=[{"Key": "tag-key", "Values": [bad_value]}])
    )
    expected = ("InvalidParameterException", f"Invalid filter values format: {bad_value}")
    assert (code, message) == expected, f"a filter value with '#' gave {(code, message)!r}"

    again = _values_by_tag_key(sm, tag_key)
    assert again == {name: payload}, (
        f"after the refused filter the legal filter found {len(again)} secret(s), expected 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
