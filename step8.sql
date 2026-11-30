-- step8.sql : 채팅 메시지 삭제 (나에게서만 삭제 / 모두에게서 삭제)
-- Supabase SQL Editor에서 편집기를 비우고 전체를 붙여넣어 실행하세요. 여러 번 실행해도 안전해요.

-- 1) '모두에게서 삭제' 표시 열
alter table public.messages add column if not exists deleted_at timestamptz;

-- 2) '나에게서만 삭제' 기록 (누가 어떤 메시지를 숨겼는지). 상대방은 이 기록을 볼 수 없어요.
create table if not exists public.message_hides (
  message_id bigint not null references public.messages(id) on delete cascade,
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (message_id, user_id)
);
alter table public.message_hides enable row level security;
revoke all on public.message_hides from anon, authenticated;
grant select on public.message_hides to authenticated;
drop policy if exists "message_hides_select_own" on public.message_hides;
create policy "message_hides_select_own" on public.message_hides for select to authenticated
  using (user_id = auth.uid());

-- 3) 내가 숨긴 메시지는 내 조회 결과(대화창, 대화 목록, 안 읽은 수)에서 빠지게 함
drop policy if exists "messages_select" on public.messages;
create policy "messages_select" on public.messages for select to authenticated
  using (
    exists (
      select 1 from public.conversations c
      where c.id = messages.conversation_id and auth.uid() in (c.user_a, c.user_b)
    )
    and not exists (
      select 1 from public.message_hides h
      where h.message_id = messages.id and h.user_id = auth.uid()
    )
  );

-- 4) 나에게서만 삭제: 내가 참여한 대화의 메시지라면 보낸 사람과 상관없이 숨김
create or replace function public.hide_message(p_id bigint)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then raise exception 'message_not_found'; end if;
  if not exists (
    select 1 from public.messages m
    join public.conversations c on c.id = m.conversation_id
    where m.id = p_id and auth.uid() in (c.user_a, c.user_b)
  ) then
    raise exception 'message_not_found';
  end if;
  insert into public.message_hides (message_id, user_id) values (p_id, auth.uid())
  on conflict do nothing;
end;
$$;

-- 5) 모두에게서 삭제: 내가 보낸 메시지만. 내용은 지우고 '삭제된 메시지입니다'로 바뀜
--    (행은 남겨서, 메시지 요청 단계의 1개 제한을 삭제로 우회하지 못하게 함)
create or replace function public.delete_message_for_all(p_id bigint)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.messages
     set body = '삭제된 메시지입니다',
         deleted_at = now(),
         read_at = coalesce(read_at, now())
   where id = p_id and sender_id = auth.uid() and deleted_at is null;
  if not found then raise exception 'message_not_found'; end if;
end;
$$;

revoke all on function public.hide_message(bigint) from public, anon;
revoke all on function public.delete_message_for_all(bigint) from public, anon;
grant execute on function public.hide_message(bigint) to authenticated;
grant execute on function public.delete_message_for_all(bigint) to authenticated;

notify pgrst, 'reload schema';
