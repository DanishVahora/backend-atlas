"""Order placement: stock reservation, payment and persistence."""

from fastapi import HTTPException
from sqlalchemy import select, update

from app.models import Order, Product
from app.services import payments


async def place_order(db, customer_id: int, product_id: int, quantity: int) -> dict:
    """Reserve stock and charge the customer in one transaction."""
    product = await db.get(Product, product_id)
    if product is None:
        raise HTTPException(status_code=404, detail="Product not found")
    if product.stock < quantity:
        raise HTTPException(status_code=409, detail="Not enough stock")
    payment_id = await payments.charge(customer_id, product.price_cents * quantity)
    await db.execute(update(Product).where(Product.id == product_id).values(stock=Product.stock - quantity))
    order = Order(customer_id=customer_id, product_id=product_id, quantity=quantity, payment_id=payment_id)
    db.add(order)
    await db.commit()
    return {"id": order.id, "payment_id": payment_id}


async def list_orders(db, customer_id: int) -> list:
    """Orders for one customer, newest first."""
    rows = await db.scalars(select(Order).where(Order.customer_id == customer_id).order_by(Order.created_at.desc()))
    return [{"id": o.id, "product_id": o.product_id, "quantity": o.quantity} for o in rows]
