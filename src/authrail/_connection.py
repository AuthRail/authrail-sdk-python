"""Resolve application identity from the authenticated local sidecar."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime

import httpx

from ._http import response_object
from .types import AuthRailError


async def sidecar_identity(
    client: httpx.AsyncClient, sidecar_url: str, adapter_token: str
) -> tuple[str, str]:
    # Callers validate the URL/token before creating this authenticated request.
    try:
        async with (
            asyncio.timeout(5.0),
            client.stream(
                "GET",
                sidecar_url.rstrip("/") + "/integration-operations",
                headers={"Authorization": "Bearer " + adapter_token, "Accept": "application/json"},
                follow_redirects=False,
                timeout=5.0,
            ) as response,
        ):
            if response.status_code != 200:
                raise AuthRailError(
                    "Sidecar identity is unavailable; check its connection and Rails"
                )
            value = await response_object(response, 512 * 1024)
        from .observe import _UUID, _matches

        expiry = value.get("expiresAt")
        parsed_expiry = (
            datetime.fromisoformat(expiry.replace("Z", "+00:00")) if type(expiry) is str else None
        )
        valid_expiry = (
            parsed_expiry is not None
            and parsed_expiry.tzinfo is not None
            and parsed_expiry.timestamp() > time.time()
        )
        sequence = value.get("sequence")
        if not (
            type(value.get("formatVersion")) is int
            and value["formatVersion"] == 1
            and _matches(_UUID, value.get("organisationId"))
            and _matches(_UUID, value.get("deploymentId"))
            and _matches(_UUID, value.get("bundleId"))
            and type(sequence) is int
            and sequence >= 1
            and value.get("mode") in ("observe", "enforce")
            and valid_expiry
        ):
            raise AuthRailError("Sidecar identity response is invalid or expired")
        return str(value["organisationId"]), str(value["deploymentId"])
    except (httpx.HTTPError, TimeoutError, ValueError, OverflowError, TypeError):
        raise AuthRailError("Sidecar identity response is unavailable or invalid") from None
