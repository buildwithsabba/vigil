import Stripe from 'stripe';
import { createServerClient } from '@/lib/supabase-server';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const PRICES: Record<string, string> = { course: 'price_course_eur' };

export async function POST(req: Request) {
  const supabase = createServerClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response('Unauthorized', { status: 401 });
  const { product } = await req.json();
  const price = PRICES[product];
  if (!price) return new Response('Unknown product', { status: 400 });
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price, quantity: 1 }],
    mode: 'payment',
    client_reference_id: user.id,
    success_url: 'https://shop.example/success',
  });
  return Response.json({ url: session.url });
}
