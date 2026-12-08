from __future__ import annotations

from collections.abc import Collection

from fastapi import HTTPException, Request, status
from pydantic import BaseModel, ConfigDict


class StrictRequestModel(BaseModel):
    """Base Pydantic model rejecting any unexpected or protected fields."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


async def reject_unexpected_form_fields(
    request: Request,
    allowed_fields: Collection[str],
) -> None:
    """Reject any form submission containing unexpected or protected fields (HTTP 422).

    Prevents mass-assignment attempts such as injecting `role`, `is_admin`,
    `sha256_hex`, `current_custodian_id`, or `status` into form payloads.
    """
    form = await request.form()
    allowed = set(allowed_fields)
    unexpected = sorted({key for key in form.keys() if key not in allowed})
    if unexpected:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unexpected field(s) rejected: {', '.join(unexpected)}",
        )
