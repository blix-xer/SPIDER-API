alter table public.whatsapp_sessions
    add column if not exists runtime_lease_owner text,
    add column if not exists runtime_lease_expires_at timestamptz;

do $migration$
begin
    if not exists (
        select 1
          from pg_constraint
         where conname = 'whatsapp_sessions_runtime_lease_pair_check'
           and conrelid = 'public.whatsapp_sessions'::regclass
    ) then
        alter table public.whatsapp_sessions
            add constraint whatsapp_sessions_runtime_lease_pair_check
            check (
                (runtime_lease_owner is null and runtime_lease_expires_at is null)
                or
                (runtime_lease_owner is not null and runtime_lease_expires_at is not null)
            );
    end if;
end
$migration$;
