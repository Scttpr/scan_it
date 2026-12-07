-- +goose Up
-- Rotation of the internal CA (docs/operations.md#rotating-the-internal-ca).
-- Both columns are written at each poll and only read by `admin ca status`
-- and `admin ca finish`, which need to know which collectors still depend
-- on the CA being replaced. null: not polled since this migration.

-- SHA-256 of the CA that issued the certificate of the collector's last call.
alter table collectors add column cert_ca_sha256 bytea
    check (cert_ca_sha256 is null or length(cert_ca_sha256) = 32);
-- SHA-256 of the CA certificates the collector reported trusting for the
-- server at its last poll (empty: a collector from before CA rotation).
alter table collectors add column trusted_ca_sha256 bytea[]
    check (trusted_ca_sha256 is null or cardinality(trusted_ca_sha256) <= 16);

-- +goose Down
alter table collectors drop column if exists trusted_ca_sha256;
alter table collectors drop column if exists cert_ca_sha256;
