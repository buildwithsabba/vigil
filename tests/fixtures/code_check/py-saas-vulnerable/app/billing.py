import json

import stripe
from fastapi import APIRouter, Request

from .db import execute

router = APIRouter()
stripe.api_key = "{{stripe_live}}"


@router.post("/stripe/webhook")
async def stripe_webhook(request: Request):
    event = json.loads(await request.body())
    if event["type"] == "checkout.session.completed":
        session = event["data"]["object"]
        execute("update orders set status = 'paid' where id = %s",
                (session["client_reference_id"],))
    return {"ok": True}


@router.post("/checkout")
async def checkout(request: Request):
    body = await request.json()
    session = stripe.checkout.Session.create(
        line_items=[{"price_data": {"currency": "eur", "unit_amount": body["amount"],
                                    "product_data": {"name": "Pro plan"}}, "quantity": 1}],
        mode="payment", success_url="https://saas.example/thanks")
    return {"url": session.url}
