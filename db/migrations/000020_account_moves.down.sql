DROP TABLE IF EXISTS account_move_imports;
DROP TABLE IF EXISTS account_moves;
ALTER TABLE federation_settings
    DROP COLUMN IF EXISTS moves_in,
    DROP COLUMN IF EXISTS moves_out;
