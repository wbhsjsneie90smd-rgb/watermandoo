-- ============================================================
-- step6.sql : 기술 레벨 신뢰도 (근거 첨부 + 친구 확인)
-- 실행 순서: step2 → step3 → step3b → step4 → step5 → step6
-- Supabase 대시보드의 SQL Editor에서 한 번에 실행하세요. 여러 번 실행해도 안전해요.
-- (이메일 등 바꿀 값은 없어요. 그대로 붙여넣어 실행하면 돼요.)
-- ============================================================


-- ===== 1) 기술별 근거(링크 + 한 줄 설명) =====
-- 예: {"JavaScript": {"url": "https://github.com/...", "note": "쇼핑몰 프론트 개발"}}
alter table public.portfolios add column if not exists skill_evidence jsonb not null default '{}'::jsonb;

alter table public.portfolios drop constraint if exists portfolios_skill_evidence_check;
alter table public.portfolios add  constraint portfolios_skill_evidence_check
  check (jsonb_typeof(skill_evidence) = 'object' and pg_column_size(skill_evidence) <= 20000);


-- ===== 2) 친구의 기술 레벨 확인 =====
-- "이 사람의 이 기술은 이 레벨이 맞다"는 표시예요. 수락된 친구만 남길 수 있어요.
-- 확인한 시점의 레벨(level)을 함께 저장해서, 나중에 본인이 레벨을 올리면 확인이 자동으로 무효가 돼요.

create table if not exists public.skill_endorsements (
  portfolio_id uuid not null references auth.users(id) on delete cascade,
  skill        text not null check (char_length(skill) between 1 and 60),
  endorser_id  uuid not null default auth.uid() references auth.users(id) on delete cascade,
  level        smallint not null check (level between 1 and 10),
  created_at   timestamptz not null default now(),
  primary key (portfolio_id, skill, endorser_id),
  check (portfolio_id <> endorser_id)
);

create index if not exists skill_endorsements_portfolio_idx on public.skill_endorsements (portfolio_id);

alter table public.skill_endorsements enable row level security;
grant select, insert, delete on public.skill_endorsements to authenticated;

-- 로그인한 사람은 누구나 확인 수를 볼 수 있어요.
drop policy if exists endorsements_select on public.skill_endorsements;
create policy endorsements_select on public.skill_endorsements
  for select to authenticated using (true);

-- 남기는 건 "본인 명의 + 수락된 친구 관계"일 때만 가능해요.
drop policy if exists endorsements_insert on public.skill_endorsements;
create policy endorsements_insert on public.skill_endorsements
  for insert to authenticated
  with check (
    endorser_id = auth.uid()
    and portfolio_id <> auth.uid()
    and exists (
      select 1 from public.friendships f
      where f.status = 'accepted'
        and ((f.requester_id = auth.uid() and f.addressee_id = portfolio_id)
          or (f.requester_id = portfolio_id and f.addressee_id = auth.uid()))
    )
  );

-- 내가 남긴 확인만 취소할 수 있어요.
drop policy if exists endorsements_delete on public.skill_endorsements;
create policy endorsements_delete on public.skill_endorsements
  for delete to authenticated using (endorser_id = auth.uid());

-- 도배 방지: 1시간에 30개까지 (관리자 제외)
create or replace function public.limit_endorsements_rate()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if public.is_admin() then return new; end if;
  if (select count(*) from public.skill_endorsements
       where endorser_id = new.endorser_id
         and created_at > now() - interval '1 hour') >= 30 then
    raise exception 'rate_limit';
  end if;
  return new;
end $$;

drop trigger if exists endorsements_rate_limit on public.skill_endorsements;
create trigger endorsements_rate_limit before insert on public.skill_endorsements
  for each row execute function public.limit_endorsements_rate();

-- 새로 생긴 열과 표를 API가 바로 알아보게 해요.
notify pgrst, 'reload schema';
