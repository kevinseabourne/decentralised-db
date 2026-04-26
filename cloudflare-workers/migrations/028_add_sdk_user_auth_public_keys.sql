-- Add challenge-auth public keys for SDK user authentication hardening.
ALTER TABLE sdk_users ADD COLUMN auth_public_key TEXT;
