"""Client for the external payments provider."""

import httpx
from fastapi import HTTPException

from app.config import settings


async def charge(customer_id: int, amount_cents: int) -> str:
    """Charge the customer's saved card; returns the provider's payment id."""
    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.post(
            f"{settings.payments_api_url}/v1/charges",
            json={"customer": customer_id, "amount": amount_cents},
            headers={"Authorization": f"Bearer {settings.payments_api_key}"},
        )
    if resp.status_code == 402:
        raise HTTPException(status_code=402, detail="Payment declined")
    resp.raise_for_status()
    return resp.json()["id"]
