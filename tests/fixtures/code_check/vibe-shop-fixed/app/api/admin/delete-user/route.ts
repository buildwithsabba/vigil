import { supabaseAdmin } from '@/lib/supabase-admin';
import { createServerClient } from '@/lib/supabase-server';

export async function POST(req: Request) {
  const supabase = createServerClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || user.app_metadata?.role !== 'admin') {
    return new Response('Forbidden', { status: 403 });
  }
  const { userId } = await req.json();
  await supabaseAdmin.auth.admin.deleteUser(userId);
  return Response.json({ ok: true });
}
