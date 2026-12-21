import { supabaseAdmin } from '@/lib/supabase-admin';

// Marks the order paid when Stripe says so.
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    await supabaseAdmin.from('orders').update({ status: 'paid' }).eq('id', session.client_reference_id);
  }
  return new Response('ok');
}
