"""batch-get-secret-value-filter-with-eleven-values-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-filter-with-eleven-values-rejected"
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


def _served(sm, filters) -> dict[str, str]:
    out: dict[str, str] = {}
    token = None
    while True:
        kwargs = {"Filters": filters}
        if token:
            kwargs["NextToken"] = token
        page = sm.batch_get_secret_value(**kwargs)
        out.update({v["Name"]: v["SecretString"] for v in page["SecretValues"]})
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A BatchGetSecretValue filter ORs up to ten Values, serving every secret any value matches,
    and a filter carrying eleven Values refuses the whole request.
    """
    sm = ctx.client("secretsmanager")
    base = ctx.unique_name("sim2real-smval-")
    first, second = f"{base}-north", f"{base}-south"
    for secret, body in ((first, "north-body"), (second, "south-body")):
        sm.create_secret(Name=secret, SecretString=body, Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(lambda s=secret: _drop_secret(sm, s))

    unmatched = [f"{base}-none{i}" for i in range(8)]
    ten = [{"Key": "name", "Values": [first, second, *unmatched]}]
    want = {first: "north-body", second: "south-body"}
    # The filter index is eventually consistent with CreateSecret: poll until both are served.
    served: dict[str, str] = {}
    for attempt in range(30):
        served = _served(sm, ten)
        if served == want:
            break
        time.sleep(min(2 ** attempt, 5))
    assert served == want, (
        f"ten values must serve both secrets with their values, got {sorted(served.values())!r}"
    )

    eleven = [{"Key": "name", "Values": [first, second, *unmatched, f"{base}-none8"]}]
    got = _refused(lambda: sm.batch_get_secret_value(Filters=eleven))
    expected = (
        "InvalidParameterException",
        "The filter list has too many filters. You can include up to 10 filters.",
    )
    assert got == expected, f"a filter with eleven values must be refused as {expected!r}, got {got!r}"

    one = _served(sm, [{"Key": "name", "Values": [second, *unmatched]}])
    assert one == {second: "south-body"}, (
        f"dropping one name from the values must serve only the other secret, got {sorted(one.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
