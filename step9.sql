-- step9.sql : 기술 레벨 '친구 확인'은 가입 7일 이상 + 포트폴리오를 작성한 계정만 가능
-- (step6.sql을 먼저 실행한 상태에서 실행하세요. 여러 번 실행해도 안전해요.)
-- 기간을 바꾸고 싶으면 아래 interval '7 days' 의 숫자만 고치면 돼요.

create or replace function public.can_endorse()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select
    exists (
      select 1 from auth.users u
      where u.id = auth.uid()
        and u.created_at <= now() - interval '7 days'
    )
    and exists (
      select 1 from public.portfolios p
      where p.user_id = auth.uid()
    );
$$;

revoke all on function public.can_endorse() from public, anon;
grant execute on function public.can_endorse() to authenticated;

drop policy if exists endorsements_insert on public.skill_endorsements;
create policy endorsements_insert on public.skill_endorsements
  for insert to authenticated
  with check (
    endorser_id = auth.uid()
    and portfolio_id <> auth.uid()
    and public.can_endorse()
    and exists (
      select 1 from public.friendships f
      where f.status = 'accepted'
        and ((f.requester_id = auth.uid() and f.addressee_id = portfolio_id)
          or (f.requester_id = portfolio_id and f.addressee_id = auth.uid()))
    )
  );

notify pgrst, 'reload schema';
