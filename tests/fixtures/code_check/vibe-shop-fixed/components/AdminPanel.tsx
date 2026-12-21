'use client';
// Shown only to admins; the server re-checks the role on every admin request.
export function AdminPanel({ onWipe }: { onWipe: () => Promise<void> }) {
  return <button onClick={onWipe}>Wipe test orders</button>;
}
