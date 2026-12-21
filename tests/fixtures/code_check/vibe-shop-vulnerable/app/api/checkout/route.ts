import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const body = await req.json();
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price_data: { currency: 'eur', unit_amount: body.amount,
      product_data: { name: body.name } }, quantity: 1 }],
    mode: 'payment',
    success_url: 'https://shop.example/success',
  });
  return Response.json({ url: session.url });
}
