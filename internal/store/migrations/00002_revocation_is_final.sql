-- +goose Up
-- A revoked key must stay revoked, even if a tool or an operator makes a mistake.
-- +goose StatementBegin
CREATE FUNCTION refuse_unrevoke() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
        RAISE EXCEPTION 'a revoked key cannot be changed' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER revocation_is_final BEFORE UPDATE ON api_keys
    FOR EACH ROW EXECUTE FUNCTION refuse_unrevoke();
