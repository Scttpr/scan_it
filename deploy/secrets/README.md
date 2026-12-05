# Secrets for the compose deployment

This directory holds the secret files that `deploy/compose.yaml` mounts into
the containers. Everything in it except this file is ignored by git.

`scripts/quickstart.sh up` creates them for a trial. To create the files on
the deployment host by hand:

```sh
umask 077
openssl rand -hex 32 > db_password
printf 'postgres://scanit:%s@db:5432/scanit?sslmode=disable\n' "$(cat db_password)" > database_url
chmod 0700 .
chmod 0644 db_password database_url
```

| File | Read by | Content |
|---|---|---|
| `db_password` | PostgreSQL container, at first start | Password of the `scanit` database role |
| `database_url` | Server container | Connection URL including that password |
| `admin_password` | Nobody; written by `scripts/quickstart.sh` only | Generated password of the trial `admin` account |

Notes:

- The directory is mode 0700, so other users of the host cannot reach the
  files. The files themselves are world-readable so that the non-root user
  inside each container can read them through the bind mount.
- `sslmode=disable` is acceptable only because the database is on an
  internal container network on the same host. If the database is on
  another host, use `sslmode=verify-full` and supply the CA.
- Changing `db_password` after the first start does not change the role's
  password in an existing database volume.
