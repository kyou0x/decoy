# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""HTTP error helpers."""

from typing import NoReturn

from fastapi import HTTPException, status
from pydantic import BaseModel


class ErrorResponse(BaseModel):
    detail: str


def not_implemented() -> NoReturn:
    """Placeholder used by wave-0 router stubs; replaced by the real implementation."""
    raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail="Not implemented")
