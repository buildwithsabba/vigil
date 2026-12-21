'use client';
import { supabaseAdmin } from '@/lib/supabase-admin';

export function AdminPanel() {
  const isAdmin = localStorage.getItem('isAdmin') === 'true';
  if (!isAdmin) return null;
  return <button onClick={() => supabaseAdmin.from('orders').delete().neq('id', '')}>Wipe</button>;
}
