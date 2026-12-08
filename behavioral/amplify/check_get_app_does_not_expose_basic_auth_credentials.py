"""get-app-does-not-expose-basic-auth-credentials."""
from __future__ import annotations

import base64
import binascii
import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-app-does-not-expose-basic-auth-credentials"
GROUP = "access-control"
SERVICES = ["amplify"]

# Placeholder basic-auth credential made up for this check: not a real identity and not an AWS
# published example. Both halves are distinctive so a substring search of a whole response cannot
# match unrelated text.
_BASIC_USER = "sim2real-basic-user"
_BASIC_PASSWORD = "sim2real-basic-pw"


def _strict_decoded(value) -> str | None:
    """The latin-1 decode of a strictly valid base64 string, or None when it is not one."""
    if not isinstance(value, str) or not value:
        return None
    try:
        return base64.b64decode(value, validate=True).decode("latin-1")
    except (binascii.Error, ValueError):
        return None


def _assert_no_secret(op: str, resp: dict, submitted: str) -> None:
    """No verbatim credential in ``resp``, and no base64 value in it decodes to the password."""
    raw = json.dumps(resp, default=str)
    for label, secret in (("password", _BASIC_PASSWORD), ("username", _BASIC_USER),
                          ("submitted base64 digest", submitted)):
        assert secret not in raw, f"{op} response contains the basic-auth {label} verbatim"
    for key in ("app", "branch"):
        decoded = _strict_decoded((resp.get(key) or {}).get("basicAuthCredentials"))
        # The service may return the username inside an encoded value; the password never.
        if decoded is not None:
            assert _BASIC_PASSWORD not in decoded, (
                f"{op} returned a basicAuthCredentials value that decodes to the plaintext password"
            )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With basic auth enabled on an app and a branch, GetApp and GetBranch report that it is
    enabled but never return the credential: not the password or username verbatim, not the
    submitted base64 digest, and no strictly valid base64 value that decodes to the password.

    Reference: https://docs.aws.amazon.com/amplify/latest/APIReference/API_GetApp.html
    """
    amp = ctx.client("amplify")
    submitted = base64.b64encode(f"{_BASIC_USER}:{_BASIC_PASSWORD}".encode()).decode()
    app_id = _create_app(ctx, enableBasicAuth=True, basicAuthCredentials=submitted)["appId"]
    amp.create_branch(appId=app_id, branchName="main", enableBasicAuth=True,
                      basicAuthCredentials=submitted)

    app_resp = amp.get_app(appId=app_id)
    app = app_resp["app"]
    # Positive control: basic auth IS configured, so a bare absence is not a trivial pass.
    assert app.get("enableBasicAuth") is True, (
        f"GetApp reports enableBasicAuth {app.get('enableBasicAuth')!r}, expected True"
    )
    _assert_no_secret("GetApp", app_resp, submitted)

    branch_resp = amp.get_branch(appId=app_id, branchName="main")
    branch = branch_resp["branch"]
    assert branch.get("enableBasicAuth") is True, (
        f"GetBranch reports enableBasicAuth {branch.get('enableBasicAuth')!r}, expected True"
    )
    _assert_no_secret("GetBranch", branch_resp, submitted)


def _create_app(ctx, **kwargs) -> dict:
    """CreateApp under a sim2real name, its delete registered the moment the id exists.

    Throttling is left to botocore's adaptive retry mode rather than a hand-rolled backoff loop;
    every refusal botocore does not retry is raised.
    """
    amp = ctx.client("amplify", config=Config(retries={"mode": "adaptive", "max_attempts": 10}))
    kwargs.setdefault("name", ctx.unique_name("sim2real-amp-"))
    kwargs.setdefault("tags", {"sim2real": CHECK})
    app = amp.create_app(**kwargs)["app"]
    app_id = app["appId"]
    ctx.on_cleanup(lambda: _delete_app_quietly(amp, app_id))
    return app


def _delete_app_quietly(amp, app_id: str) -> None:
    """The teardown slot for an app: NotFound means already gone; anything else raises."""
    try:
        amp.delete_app(appId=app_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
