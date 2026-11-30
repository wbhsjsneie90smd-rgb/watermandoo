-- step7.sql : 포트폴리오 디자인 확장 (테마 10종, 글꼴, 카드 모양, 직접 색, 배경 무늬, 커버 이미지)
-- Supabase SQL Editor에서 편집기를 비우고 전체를 붙여넣어 실행하세요. 여러 번 실행해도 안전해요.

-- 1) 테마 종류 늘리기
alter table public.portfolios drop constraint if exists portfolios_theme_check;
alter table public.portfolios add  constraint portfolios_theme_check
  check (theme in ('lavender', 'pink', 'mint', 'sky', 'sunset', 'rose', 'gold', 'forest', 'ocean', 'mono'));

-- 2) 나머지 디자인 설정(글꼴·카드 모양·직접 색·무늬·커버 주소)은 한 칸에 모아 저장
alter table public.portfolios add column if not exists design jsonb not null default '{}'::jsonb;

alter table public.portfolios drop constraint if exists portfolios_design_check;
alter table public.portfolios add  constraint portfolios_design_check
  check (jsonb_typeof(design) = 'object' and pg_column_size(design) <= 2000);

notify pgrst, 'reload schema';
