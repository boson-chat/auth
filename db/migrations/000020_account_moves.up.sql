-- Account moves (docs/federation.md#account-moves): a user brings their
-- account from one Boson server (the old one) to another (the new one).

-- Admin switches: may accounts be moved here (in) / away from here (out).
-- NULL follows FEDERATION_MOVES_IN / FEDERATION_MOVES_OUT.
ALTER TABLE federation_settings
    ADD COLUMN moves_in boolean,
    ADD COLUMN moves_out boolean;

-- Old server: an account that moved away. Profile lookups and the app
-- show "moved to <moved_to>". old_account is what the user chose for this
-- account: keep (as it is), pointer (read-only pointer, the default) or
-- delete (pointer until delete_after, then the account is deleted).
CREATE TABLE account_moves (
    user_id       text PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    moved_to      text NOT NULL,           -- bob@boson.chat
    target_domain text NOT NULL,           -- boson.chat
    target_issuer text NOT NULL,           -- https://auth.boson.chat
    old_account   text NOT NULL CHECK (old_account IN ('keep', 'pointer', 'delete')),
    delete_after  timestamptz,
    moved_at      timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((old_account = 'delete') = (delete_after IS NOT NULL))
);
CREATE INDEX account_moves_delete_after_idx ON account_moves (delete_after) WHERE delete_after IS NOT NULL;

-- New server: a move into an account here. kind 'transfer' starts as a
-- pending request the user made here (ticket_hash = sha256 of the one-time
-- ticket the old server's bundle must carry) and is completed by the old
-- server's signed bundle; kind 'file' is an uploaded export file, completed
-- at once. data is the validated bundle content (profile, settings,
-- servers, networks); never chat history or passwords.
CREATE TABLE account_move_imports (
    id              text PRIMARY KEY,      -- mvi_…
    user_id         text NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('transfer', 'file')),
    status          text NOT NULL CHECK (status IN ('pending', 'completed')),
    source_domain   text NOT NULL,         -- ircforever.org
    ticket_hash     text UNIQUE,
    source_issuer   text,
    source_subject  text,
    source_identity text,                  -- alice@ircforever.org
    data            jsonb,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    completed_at    timestamptz,
    CHECK ((kind = 'transfer') = (ticket_hash IS NOT NULL))
);
CREATE INDEX account_move_imports_user_id_idx ON account_move_imports (user_id, created_at DESC);
CREATE INDEX account_move_imports_created_at_idx ON account_move_imports (created_at);
