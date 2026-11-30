-- ============================================================
-- step5.sql : 관리자 서버 판별 / 요청 횟수 제한 / 포트폴리오 디자인
-- 실행 순서: step2 → step3 → step3b → step4 → step5
-- Supabase 대시보드의 SQL Editor에서 한 번에 실행하세요. 여러 번 실행해도 안전해요.
--
-- ⚠️ 실행 전에 아래 1)번의 admin_email 값을 본인의 관리자 이메일로 바꿔야 해요.
--    바꾸지 않으면 오류가 나면서 멈춰요. (관리자 권한을 잃지 않게 하는 안전장치예요.)
-- ============================================================


-- ===== 1) 관리자 목록을 서버에 두기 =====
-- 화면 코드에는 관리자 정보가 더 이상 들어가지 않고, 서버가 is_admin()으로 판단해요.

create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

-- 정책을 하나도 만들지 않아서 앱(API)에서는 이 표를 읽거나 쓸 수 없어요.
-- 관리자 추가·삭제는 SQL Editor에서만 할 수 있어요.
alter table public.admins enable row level security;
revoke all on public.admins from anon, authenticated;

do $$
declare
  admin_email text := 'YOUR_ADMIN_EMAIL@example.com';   -- ← 이 줄의 이메일을 바꾸세요
  admin_id uuid;
begin
  if admin_email = 'YOUR_ADMIN_EMAIL@example.com' then
    raise exception '관리자 이메일을 먼저 바꿔주세요. (step5.sql의 admin_email 값)';
  end if;
  select id into admin_id from auth.users where email = admin_email;
  if admin_id is null then
    raise exception '이 이메일로 가입한 사용자가 없어요: %', admin_email;
  end if;
  insert into public.admins (user_id) values (admin_id) on conflict do nothing;
end $$;

-- 기존 함수를 "이메일 비교"에서 "admins 표에 있는지 확인"으로 바꿔요.
-- step4의 정책·함수들은 모두 is_admin()을 쓰므로 그대로 동작해요.
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (select 1 from public.admins where user_id = auth.uid());
$$;
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;


-- ===== 2) 요청 횟수 제한 (도배 방지) =====
-- 한도를 넘으면 'rate_limit' 오류가 나고, 화면에는 안내 문구가 떠요. 관리자는 제한이 없어요.
--   코멘트·답글 : 5분에 10개
--   신고       : 1시간에 5건
--   친구 요청   : 1시간에 20건
--   메시지     : 1분에 30개

create or replace function public.limit_comments_rate()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if public.is_admin() then return new; end if;
  if (select count(*) from public.comments
       where author_id = new.author_id
         and created_at > now() - interval '5 minutes') >= 10 then
    raise exception 'rate_limit';
  end if;
  return new;
end $$;

create or replace function public.limit_reports_rate()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if public.is_admin() then return new; end if;
  if (select count(*) from public.reports
       where reporter_id = new.reporter_id
         and created_at > now() - interval '1 hour') >= 5 then
    raise exception 'rate_limit';
  end if;
  return new;
end $$;

create or replace function public.limit_friend_requests_rate()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if public.is_admin() then return new; end if;
  if (select count(*) from public.friendships
       where requester_id = new.requester_id
         and created_at > now() - interval '1 hour') >= 20 then
    raise exception 'rate_limit';
  end if;
  return new;
end $$;

create or replace function public.limit_messages_rate()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if public.is_admin() then return new; end if;
  if (select count(*) from public.messages
       where sender_id = new.sender_id
         and created_at > now() - interval '1 minute') >= 30 then
    raise exception 'rate_limit';
  end if;
  return new;
end $$;

drop trigger if exists comments_rate_limit on public.comments;
create trigger comments_rate_limit before insert on public.comments
  for each row execute function public.limit_comments_rate();

drop trigger if exists reports_rate_limit on public.reports;
create trigger reports_rate_limit before insert on public.reports
  for each row execute function public.limit_reports_rate();

drop trigger if exists friendships_rate_limit on public.friendships;
create trigger friendships_rate_limit before insert on public.friendships
  for each row execute function public.limit_friend_requests_rate();

drop trigger if exists messages_rate_limit on public.messages;
create trigger messages_rate_limit before insert on public.messages
  for each row execute function public.limit_messages_rate();


-- ===== 3) 포트폴리오 디자인 (색상 테마 + 배치) =====
alter table public.portfolios add column if not exists theme  text not null default 'lavender';
alter table public.portfolios add column if not exists layout text not null default 'classic';

alter table public.portfolios drop constraint if exists portfolios_theme_check;
alter table public.portfolios add  constraint portfolios_theme_check
  check (theme in ('lavender', 'pink', 'mint', 'sky', 'sunset'));

alter table public.portfolios drop constraint if exists portfolios_layout_check;
alter table public.portfolios add  constraint portfolios_layout_check
  check (layout in ('classic', 'grid', 'minimal'));

-- 새로 생긴 열을 API가 바로 알아보게 해요.
notify pgrst, 'reload schema';
