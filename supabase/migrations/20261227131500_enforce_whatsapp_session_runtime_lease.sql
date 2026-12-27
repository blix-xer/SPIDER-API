drop function if exists public.sync_whatsapp_session_keys(uuid, jsonb, jsonb);

create function public.sync_whatsapp_session_keys(
    p_session_id uuid,
    p_upserts jsonb,
    p_deletes jsonb,
    p_runtime_lease_owner text
)
returns jsonb
language plpgsql
security invoker
set search_path = ''
as $function$
declare
    v_upsert_count integer;
    v_delete_count integer;
begin
    if jsonb_typeof(p_upserts) <> 'array'
       or jsonb_typeof(p_deletes) <> 'array' then
        raise exception 'Session-key batches must be JSON arrays.';
    end if;

    v_upsert_count := jsonb_array_length(p_upserts);
    v_delete_count := jsonb_array_length(p_deletes);

    if v_upsert_count > 10000 or v_delete_count > 10000 then
        raise exception 'Session-key batch is too large.';
    end if;

    -- Lock the session row and verify that this exact runtime still owns it.
    perform 1
      from public.whatsapp_sessions
     where id = p_session_id
       and status = 'connected'
       and session_id_delivered = true
       and runtime_lease_owner = p_runtime_lease_owner
       and runtime_lease_expires_at > pg_catalog.now()
     for update;

    if not found then
        raise exception 'Session runtime lease is no longer active.';
    end if;

    if exists (
        select 1
          from jsonb_to_recordset(p_upserts)
               as item(key_type text, key_id text, encrypted_value text, updated_at timestamptz)
         where item.key_type is null
            or item.key_type !~ '^[a-z0-9-]{1,80}$'
            or item.key_id is null
            or length(item.key_id) = 0
            or length(item.key_id) > 500
            or item.encrypted_value is null
            or length(item.encrypted_value) > 2000000
    ) then
        raise exception 'Invalid session-key upsert entry.';
    end if;

    if exists (
        select 1
          from jsonb_to_recordset(p_deletes)
               as item(key_type text, key_id text)
         where item.key_type is null
            or item.key_type !~ '^[a-z0-9-]{1,80}$'
            or item.key_id is null
            or length(item.key_id) = 0
            or length(item.key_id) > 500
    ) then
        raise exception 'Invalid session-key delete entry.';
    end if;

    delete from public.whatsapp_session_keys as stored
     using jsonb_to_recordset(p_deletes)
           as item(key_type text, key_id text)
     where stored.session_id = p_session_id
       and stored.key_type = item.key_type
       and stored.key_id = item.key_id;

    insert into public.whatsapp_session_keys (
        session_id,
        key_type,
        key_id,
        encrypted_value,
        updated_at
    )
    select
        p_session_id,
        item.key_type,
        item.key_id,
        item.encrypted_value,
        coalesce(item.updated_at, pg_catalog.now())
      from jsonb_to_recordset(p_upserts)
           as item(key_type text, key_id text, encrypted_value text, updated_at timestamptz)
    on conflict (session_id, key_type, key_id)
    do update set
        encrypted_value = excluded.encrypted_value,
        updated_at = excluded.updated_at;

    return pg_catalog.jsonb_build_object(
        'saved', v_upsert_count,
        'deleted', v_delete_count
    );
end;
$function$;

revoke all on function public.sync_whatsapp_session_keys(uuid, jsonb, jsonb, text) from public;
revoke all on function public.sync_whatsapp_session_keys(uuid, jsonb, jsonb, text) from anon;
revoke all on function public.sync_whatsapp_session_keys(uuid, jsonb, jsonb, text) from authenticated;
grant execute on function public.sync_whatsapp_session_keys(uuid, jsonb, jsonb, text) to service_role;
