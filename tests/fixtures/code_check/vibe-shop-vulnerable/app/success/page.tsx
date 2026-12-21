'use client';
import { useEffect } from 'react';
import { supabase } from '@/lib/supabase';

export default function Success({ userId }: { userId: string }) {
  useEffect(() => {
    supabase.from('profiles').update({ is_pro: true }).eq('id', userId);
  }, [userId]);
  return <p>Thanks for your purchase!</p>;
}
