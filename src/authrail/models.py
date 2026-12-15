"""Invoke named AuthRail model configurations from an application."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import cast

import httpx

from .types import AuthRailError, JSONObject


class ModelsClient:
    def __init__(self, endpoint: str, adapter_token: str, http: httpx.AsyncClient) -> None:
        self._endpoint = endpoint
        self._adapter_token = adapter_token
        self._http = http

    async def invoke(
        self, name: str, input: str, *, max_output_tokens: int | None = None,
        execution_id: str | None = None,
    ) -> JSONObject:
        response = await self._http.post(
            f"{self._endpoint}/models/invoke",
            json=self._body(name, input, max_output_tokens, execution_id),
            headers={"Authorization": f"Bearer {self._adapter_token}"}, timeout=70.0,
        )
        self._check(response)
        return cast(JSONObject, response.json())

    async def stream(
        self, name: str, input: str, *, max_output_tokens: int | None = None,
        execution_id: str | None = None,
    ) -> AsyncIterator[JSONObject]:
        async with self._http.stream(
            "POST", f"{self._endpoint}/models/stream",
            json=self._body(name, input, max_output_tokens, execution_id),
            headers={"Authorization": f"Bearer {self._adapter_token}"}, timeout=70.0,
        ) as response:
            self._check(response)
            pending = b""
            done = False
            async for chunk in response.aiter_bytes():
                pending += chunk
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    if done or len(line) > 1024 * 1024:
                        raise AuthRailError("Invalid model stream")
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise AuthRailError("Invalid model stream")
                    if event.get("type") == "error":
                        raise AuthRailError("The selected model could not complete the request")
                    if event.get("type") not in ("delta", "done"):
                        raise AuthRailError("Invalid model stream")
                    done = event["type"] == "done"
                    yield cast(JSONObject, event)
                if len(pending) > 1024 * 1024:
                    raise AuthRailError("Invalid model stream")
            if pending or not done:
                raise AuthRailError("Model stream ended before completion")

    @staticmethod
    def _body(
        name: str, input: str, limit: int | None, execution_id: str | None = None
    ) -> JSONObject:
        body: JSONObject = {"name": name, "input": input}
        if limit is not None:
            body["maxOutputTokens"] = limit
        if execution_id is not None:
            body["executionId"] = execution_id
        return body

    @staticmethod
    def _check(response: httpx.Response) -> None:
        if response.status_code != 200:
            raise AuthRailError(f"AuthRail model request failed (HTTP {response.status_code})")
