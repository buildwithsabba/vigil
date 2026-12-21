create table users (id uuid primary key, email text not null, role text default 'user');
create table orders (id uuid primary key, user_id uuid references users, status text);
