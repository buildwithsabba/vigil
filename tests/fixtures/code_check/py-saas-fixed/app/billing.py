import os

import stripe
from fastapi import APIRouter, Depends, HTTPException, Request

from .db import execute
from .users import current_user

router = APIRouter()
stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
WEBHOOK_SECRET = os.environ["STRIPE_WEBHOOK_SECRET"]
PRICES = {"pro": "price_pro_eur"}


@router.post("/stripe/webhook")
async def stripe_webhook(request: Request):
    payload = await request.body()
    try:
        event = stripe.Webhook.construct_event(
            payload, request.headers.get("stripe-signature", ""), WEBHOOK_SECRET)
    except (ValueError, stripe.error.SignatureVerificationError):
        raise HTTPException(status_code=400, detail="bad signature")
    if event["type"] == "checkout.session.completed":
        session = event["data"]["object"]
        execute("update orders set status = 'paid' where id = %s",
                (session["client_reference_id"],))
    return {"ok": True}


@router.post("/checkout")
async def checkout(request: Request, user=Depends(current_user)):
    body = await request.json()
    price = PRICES.get(body.get("plan"))
    if not price:
        raise HTTPException(status_code=400, detail="unknown plan")
    session = stripe.checkout.Session.create(
        line_items=[{"price": price, "quantity": 1}], client_reference_id=user["sub"],
        mode="payment", success_url="https://saas.example/thanks")
    return {"url": session.url}
