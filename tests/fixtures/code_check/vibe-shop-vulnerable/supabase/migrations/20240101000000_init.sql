create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  email text,
  role text default 'user',
  is_pro boolean default false
);
alter table public.profiles enable row level security;
create policy "profiles are editable by anyone" on public.profiles for update using (true);

create table public.orders (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users,
  total_cents int,
  status text default 'pending'
);

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, role)
  values (new.id, new.email, new.raw_user_meta_data ->> 'role');
  return new;
end;
$$;
