"""batch-get-secret-value-next-token-past-4096-characters-rejected-as-invalid-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-next-token-past-4096-characters-rejected-as-invalid-token"
GROUP = "token-bounds"
SERVICES = ["secretsmanager"]

_STALE = ("InvalidNextTokenException", "The pagination token is no longer valid.")


def _purge(sm, secret_id: str):
    """Cleanup that force-deletes one secret; only a missing secret counts as already gone."""

    def purge() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return purge


def _rejected_with(call) -> tuple[str, str]:
    """The (code, message) pair a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _served_by_name(sm, name: str, deadline_s: float = 60.0) -> list[tuple[str, str]]:
    """Poll a name-filtered batch read until the new secret is listed (name filters index lazily)."""
    stop = time.monotonic() + deadline_s
    while True:
        page = sm.batch_get_secret_value(Filters=[{"Key": "name", "Values": [name]}])
        served = [(v["Name"], v["SecretString"]) for v in page["SecretValues"]]
        if served:
            return served
        if time.monotonic() > stop:
            raise AssertionError(f"the name filter never served the new secret in {deadline_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """BatchGetSecretValue answers a fabricated NextToken of 4096 or 4097 characters with
    InvalidNextTokenException rather than a length ValidationException, and still serves the secret.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-tokenlen-")
    filters = [{"Key": "name", "Values": [name]}]

    sm.create_secret(Name=name, SecretString="batch payload",
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_purge(sm, name))

    served = _served_by_name(sm, name)
    assert served == [(name, "batch payload")], f"the name filter served {len(served)} entries"

    for length in (4096, 4097):
        got = _rejected_with(
            lambda n=length: sm.batch_get_secret_value(Filters=filters, NextToken="Q" * n)
        )
        assert got == _STALE, f"a {length}-character NextToken gave {got!r}, expected {_STALE!r}"

    again = sm.batch_get_secret_value(Filters=filters)
    assert [(v["Name"], v["SecretString"]) for v in again["SecretValues"]] == served, (
        f"the filtered read changed after the refusals: {len(again['SecretValues'])} entries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
