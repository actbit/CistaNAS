# Experimental local SMB3 bridge

This is not a general-purpose SMB server or a Windows drive-mount option. The existing
Dokan and ordinary FUSE modes are unchanged. The experimental read-only Linux client
mode uses the same authenticated CistaNAS E2EE session as the regular FUSE command.

An administrator must provision a separate local Samba listener and account in advance.
The CistaNAS client does not start, elevate or reconfigure Samba, create system users, or
publish on the LAN. Do not start a root Samba service with a user-writable configuration.
Do not use the CistaNAS login or E2EE passphrase as the SMB credential.

The dedicated mount directory is named `mount` underneath the session directory.
Start the client interactively and enter the CistaNAS credentials when prompted:

    cistanas-fuse --smb3-bridge https://nas.example username volume /run/user/1000/session/mount

This mode permits only the mount owner and local root to inspect the read-only FUSE
mount; it does not allow other Unix identities. It requires an administrator to
permit the narrow FUSE `allow_root` option. It bypasses the kernel's direct file data
cache and does not copy content to a staging directory. Explicit copies by an SMB
client, OS swap and crash dumps are outside that guarantee.

The external service must bind only to loopback, use an SMB3-only minimum, require
signing and encryption, reject guest access, deny links out of the share, and restrict
the share and credentials to the intended mount owner. Do not expose the service on
port 445 or other ports to the LAN as part of this experiment. Stop the local share and
disconnect any mappings at logout; existing mounted file handles are part of the
mount lifetime, not a separate login session.

The draft's CI fixture uses a disposable loopback-only network namespace, a synthetic
account password, and tmpfs. It does not install or start services on a user's host.
Windows mapping integration, write/finalize and real PostgreSQL/RustFS E2E are still
required before considering this feature complete.
