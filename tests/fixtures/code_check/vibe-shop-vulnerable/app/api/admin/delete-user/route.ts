import { supabaseAdmin } from '@/lib/supabase-admin';

export async function POST(req: Request) {
  const { userId } = await req.json();
  await supabaseAdmin.auth.admin.deleteUser(userId);
  return Response.json({ ok: true });
}
