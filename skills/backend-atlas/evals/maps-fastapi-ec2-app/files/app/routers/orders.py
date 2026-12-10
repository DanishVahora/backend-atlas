"""Orders: place and list orders for the signed-in customer."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.deps import get_current_customer
from app.services import order_service

router = APIRouter(prefix="/orders", tags=["orders"], dependencies=[Depends(get_current_customer)])


class OrderIn(BaseModel):
    product_id: int
    quantity: int


@router.post("", status_code=201)
async def place_order(body: OrderIn, db: AsyncSession = Depends(get_db), customer=Depends(get_current_customer)):
    """Reserve stock, charge the card and record the order."""
    if body.quantity <= 0:
        raise HTTPException(status_code=400, detail="Quantity must be positive")
    return await order_service.place_order(db, customer.id, body.product_id, body.quantity)


@router.get("")
async def list_orders(db: AsyncSession = Depends(get_db), customer=Depends(get_current_customer)):
    """The customer's orders, newest first."""
    return await order_service.list_orders(db, customer.id)
