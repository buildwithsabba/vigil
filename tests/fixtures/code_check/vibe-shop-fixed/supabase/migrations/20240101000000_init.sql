create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  email text,
  role text default 'user',
  is_pro boolean default false
);
alter table public.profiles enable row level security;
create policy "users update their own profile" on public.profiles for update
  using (auth.uid() = id) with check (auth.uid() = id);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users,
  total_cents int,
  status text default 'pending'
);
alter table public.orders enable row level security;
create policy "users read their own orders" on public.orders for select
  using (auth.uid() = user_id);

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, role) values (new.id, new.email, 'user');
  return new;
end;
$$;
