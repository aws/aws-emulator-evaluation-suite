"""authorizer-update-applies-named-fields-only."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authorizer-update-applies-named-fields-only"
GROUP = "update-semantics"
SERVICES = ["iot"]

_PUB_ALPHA = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAy6x2bxxI8IyXvIOz6D1G\n"
    "AOLYTf9HjNyHEP/KgsU8QdQwvDObdoQ3uSO69WIXOfTl8bFUf7n+hafvsS4PToAE\n"
    "1DlBwum8+9DIYaNB7syvsBWqEoj8KWVaAECLkLSTlg/K/89QNsa3RAsqIIxdTY99\n"
    "aRR3dUzUsENfPFaowMLQO1Kf6pawjBCU5fgbKj0Pbyf5/jXf/R/V32nDANzd//+B\n"
    "ryHgRT02E/BxuiDMmQRiIpd4xuMl+5DNTzG3pLii1ESEV8E+04BJ7mbuLdqnyKcd\n"
    "9vuF+g+hZm9iPvd4J/p5vQggKnw89Jub29VLamO3uSgKdXsCR+fCZsWg99Ekin2A\n"
    "cQIDAQAB\n"
    "-----END PUBLIC KEY-----\n"
)
_PUB_BETA = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwvkYIw9pgoAMMi18gLMr\n"
    "bdMbqkN2EokopWEHIzHhPagEVRxQqvwzD6vomK4m5+kM751B3fR5kfonpOB6Vthw\n"
    "QJf9Ke35cJjKzLmx04sArJbWvAe+nBkIBgFpGkeo6Q747sLZK148BsJat23WvxV9\n"
    "l5i3R3R6RgxI2ZI4Oa7ezLq4Yb/BFRFnxVcbWw0C8i4GYOFEdlHXUMygWBa0UykK\n"
    "DN4Gy6n4Rz57tsvADVOA/Ekmp9hzIdahsZJzep5H5vjO04deG2ScawzHuardSc2N\n"
    "KKDkoWHYita5veboVB+INaBrb21wBSCGr9J1Ab4e+2hZ02tPJZP9+bGmJGEDYZjF\n"
    "DwIDAQAB\n"
    "-----END PUBLIC KEY-----\n"
)
_PUB_GAMMA = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApmM8KwMRBsMg4IzEaun+\n"
    "CKW71m1KIzHC+gt2bEbnfdpG+hywfR0wSBpamSqJD4hVWMCfP2XwRKNYE21WxocL\n"
    "ZYl+DdIMFwojlFRbK+7ErGLELyLjwjPbifpT8YG1B5vFf16g8Toay+YZyKQpES/3\n"
    "foeGESund+eI9gEDgevDFcPFVdX/w+lVPUhs+zZgkgvWtTN0qbeJ/CyhjWj+kgqd\n"
    "crehzkKc97F1XbpTWI7yN24pV5s2oznMHQjUkYnJEo/hWtEnOk2AOK7wHlWgZJ15\n"
    "b/YwO9G2/rwzdkxOhHLN3dveaPPbW/D3ucnpsJtjB8Ii0k1mtJorL0Kr5/TFlfN8\n"
    "RwIDAQAB\n"
    "-----END PUBLIC KEY-----\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless its code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _snapshot(iot, name: str) -> dict:
    return iot.describe_authorizer(authorizerName=name)["authorizerDescription"]


def _read_back(iot, name: str, applied, *, timeout_s: float = 30.0, interval_s: float = 0.5) -> dict:
    """DescribeAuthorizer until ``applied(description)`` holds; returns that description.

    Raises AssertionError naming the last description when the deadline passes.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        last = _snapshot(iot, name)
        if applied(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"update not visible on {name!r} within {timeout_s}s: {last!r}")
        time.sleep(interval_s)


def _assert_scoped_update(before: dict, after: dict, moved: set) -> None:
    """Every field outside `moved` must equal its prior value; every field inside it must not.

    lastModifiedDate has one-second resolution, so it is held to never move backwards.
    """
    for key in set(before) - moved - {"lastModifiedDate"}:
        assert after[key] == before[key], (
            f"field {key!r} changed from {before[key]!r} to {after[key]!r} though the update "
            f"named only {sorted(moved)!r}"
        )
    for key in moved - {"lastModifiedDate"}:
        assert after[key] != before[key], (
            f"field {key!r} was named by the update but its value stayed {before[key]!r}"
        )
    assert after["lastModifiedDate"] >= before["lastModifiedDate"], (
        f"lastModifiedDate moved backwards: {after['lastModifiedDate']!r} < "
        f"{before['lastModifiedDate']!r}"
    )


def _expect_error(fn, code: str, message: str) -> None:
    """Call fn(); require it to raise exactly (code, message). An unexpected success fails too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        assert err["Code"] == code, f"expected error code {code!r}, got {err['Code']!r}"
        assert err["Message"] == message, f"expected message {message!r}, got {err['Message']!r}"
        return
    raise AssertionError(f"expected {code!r} but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAuthorizer merges a new signing key into the existing map, refuses a merge that
    would exceed two keys, and a status, caching or function-ARN update changes only the
    field it names, leaving every other field (the full description) exactly as it was.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-iotauthz-")
    fn_first = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{ctx.unique_name('sim2real-iotauthz-fn1-')}"
    fn_second = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{ctx.unique_name('sim2real-iotauthz-fn2-')}"

    iot.create_authorizer(
        authorizerName=name,
        authorizerFunctionArn=fn_first,
        tokenKeyName="sim2real-iotauthz-token-key",
        tokenSigningPublicKeys={"sim2real-key-alpha": _PUB_ALPHA},
        signingDisabled=False,
        enableCachingForHttp=False,
        status="INACTIVE",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_authorizer(authorizerName=name),
                             "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: iot.update_authorizer(authorizerName=name, status="INACTIVE"),
                             "ResourceNotFoundException"))

    created = _snapshot(iot, name)
    assert created["status"] == "INACTIVE", f"expected INACTIVE on create, got {created['status']!r}"
    assert set(created["tokenSigningPublicKeys"]) == {"sim2real-key-alpha"}, (
        f"expected only the created key, got {sorted(created['tokenSigningPublicKeys'])!r}"
    )

    # A signing-key-only update must MERGE the new entry into the existing map, not replace it.
    iot.update_authorizer(authorizerName=name, tokenSigningPublicKeys={"sim2real-key-beta": _PUB_BETA})
    merged = _read_back(iot, name, lambda d: "sim2real-key-beta" in d["tokenSigningPublicKeys"])
    _assert_scoped_update(created, merged, {"tokenSigningPublicKeys", "lastModifiedDate"})
    assert set(merged["tokenSigningPublicKeys"]) == {"sim2real-key-alpha", "sim2real-key-beta"}, (
        f"expected alpha+beta after a beta-only update, got {sorted(merged['tokenSigningPublicKeys'])!r}"
    )
    assert merged["tokenSigningPublicKeys"]["sim2real-key-alpha"].strip() == _PUB_ALPHA.strip(), (
        "alpha's registered value changed though the update only named beta"
    )
    assert merged["tokenSigningPublicKeys"]["sim2real-key-beta"].strip() == _PUB_BETA.strip(), (
        f"beta's registered value does not match what the update sent"
    )

    # A third key pushes the MERGED map past the two-key ceiling and must be refused outright.
    _over_ceiling = (
        "InvalidRequestException",
        f"Number of signing keys for authorizer {name} must neither be zero nor greater than 2",
    )
    _expect_error(
        lambda: iot.update_authorizer(
            authorizerName=name, tokenSigningPublicKeys={"sim2real-key-gamma": _PUB_GAMMA}
        ),
        *_over_ceiling,
    )
    rejected = _snapshot(iot, name)
    assert rejected == merged, (
        f"a refused update must leave the full authorizer description unchanged: "
        f"{rejected!r} != {merged!r}"
    )

    # The legal neighbor of the refused call: overwriting an existing key keeps the map at two
    # entries and must succeed, proving the ceiling is evaluated on the merge result, not frozen.
    iot.update_authorizer(authorizerName=name, tokenSigningPublicKeys={"sim2real-key-beta": _PUB_GAMMA})
    overwritten = _read_back(
        iot, name,
        lambda d: d["tokenSigningPublicKeys"].get("sim2real-key-beta", "").strip() == _PUB_GAMMA.strip(),
    )
    _assert_scoped_update(rejected, overwritten, {"tokenSigningPublicKeys", "lastModifiedDate"})
    assert set(overwritten["tokenSigningPublicKeys"]) == {"sim2real-key-alpha", "sim2real-key-beta"}, (
        f"overwriting beta must not change the key set, got {sorted(overwritten['tokenSigningPublicKeys'])!r}"
    )
    assert overwritten["tokenSigningPublicKeys"]["sim2real-key-beta"].strip() == _PUB_GAMMA.strip(), (
        "overwriting beta with a new value did not take effect"
    )

    # status alone.
    iot.update_authorizer(authorizerName=name, status="ACTIVE")
    after_status = _read_back(iot, name, lambda d: d["status"] == "ACTIVE")
    _assert_scoped_update(overwritten, after_status, {"status", "lastModifiedDate"})
    assert after_status["status"] == "ACTIVE", f"expected ACTIVE, got {after_status['status']!r}"

    # caching alone.
    iot.update_authorizer(authorizerName=name, enableCachingForHttp=True)
    after_caching = _read_back(iot, name, lambda d: d["enableCachingForHttp"] is True)
    _assert_scoped_update(after_status, after_caching, {"enableCachingForHttp", "lastModifiedDate"})
    assert after_caching["enableCachingForHttp"] is True, (
        f"expected enableCachingForHttp True, got {after_caching['enableCachingForHttp']!r}"
    )

    # function ARN alone.
    iot.update_authorizer(authorizerName=name, authorizerFunctionArn=fn_second)
    after_fn = _read_back(iot, name, lambda d: d["authorizerFunctionArn"] == fn_second)
    _assert_scoped_update(after_caching, after_fn, {"authorizerFunctionArn", "lastModifiedDate"})
    assert after_fn["authorizerFunctionArn"] == fn_second, (
        f"expected authorizerFunctionArn {fn_second!r}, got {after_fn['authorizerFunctionArn']!r}"
    )
    assert after_fn["creationDate"] == created["creationDate"], (
        f"creationDate must never move: {after_fn['creationDate']!r} != {created['creationDate']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
