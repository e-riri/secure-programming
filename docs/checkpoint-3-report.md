# Secure File Manager — Checkpoint 3 Report Draft

## 1. Introduction

This project is a C17 command-line file manager for Linux/POSIX systems,
developed for the ICS0022 Secure Programming course. It provides account
setup and login, directory listing, file reading and creation, directory
creation, file deletion, and authenticated file encryption and decryption.
Managed file operations are confined to `./managed` beneath the directory
where the program is launched.

Source code and tests: [GitHub repository](https://github.com/e-riri/secure-programming).

The security objectives are to require authentication for file operations,
prevent paths from escaping the managed directory, avoid following symbolic
links, protect credentials and cryptographic keys, reject modified encrypted
files, and avoid exposing sensitive data through audit records.

## 2. Implementation

The program is implemented in one C17 source file and uses POSIX filesystem
interfaces and OpenSSL's cryptographic APIs. Build and test instructions are
provided in the project README.

### Authentication and memory

Account setup stores a random salt and a PBKDF2-HMAC-SHA256 password verifier,
not the password itself. The credential file is created exclusively, opened
without following symbolic links, and restricted to its owner. Login compares
the derived verifier using a constant-time comparison. Password input disables
terminal echo. Password buffers, derived keys, and temporary cryptographic
buffers are cleared with OpenSSL's cleansing function when no longer needed.

File operations are denied until the current process has successfully logged
in. The application is intended for one local account per working directory;
it is not a multi-account service or an operating-system authorization layer.

### Filesystem operations and input

Paths must be relative. Each path component is validated, and intermediate
directories are opened relative to directory file descriptors with
`O_NOFOLLOW`. Regular files are similarly opened without following links.
Creation uses exclusive creation, while encryption and decryption write to
private temporary files and publish with a no-replacement link operation.
This keeps incomplete or unauthenticated output from appearing under the
requested destination name.

The command parser bounds line and argument counts and supports quoted paths.
Control characters, traversal components, absolute paths, and symlinked path
components are rejected by path handling.

Encryption uses AES-256-GCM with a fresh random salt and nonce per file and
derives a 256-bit key from the logged-in password using PBKDF2-HMAC-SHA256.
The file format contains a format marker, salt, nonce, authentication tag, and
ciphertext. Decryption publishes plaintext only after GCM authentication
succeeds.

Deletion overwrites the file's current contents with zeroes, flushes the file,
then unlinks it. It rejects non-regular files and files with multiple hard
links.

### Logging and errors

The application writes JSON-lines audit events for startup, authentication,
account setup, logout, denied access, invalid commands, and file operations.
The log is owner-only and contains only a timestamp, effective user ID, event
name, and outcome. It deliberately omits passwords, derived keys, file
contents, and user-provided paths. Operational failures are reported with
generic messages rather than raw operating-system error details.

## 3. Security Analysis

### Threats addressed

- **Path traversal and absolute paths:** rejected before traversal; operations
  use directory-relative file descriptors and do not resolve paths from the
  host filesystem root.
- **Symbolic-link escapes:** intermediate directories and opened files use
  `O_NOFOLLOW`; path components are not accepted as symlinks.
- **Authentication bypass:** file commands are gated on a successful login,
  and the managed directory is owner-only.
- **Credential disclosure:** the password verifier is salted and iterated;
  password entry is hidden and sensitive working buffers are cleansed.
- **Ciphertext modification:** AES-GCM authentication detects tampering.
  Decrypted data remains in an unpublished temporary file until verification
  succeeds.
- **Unintended replacement:** creation is exclusive, and transformed output is
  published only if its destination does not already exist.
- **Log disclosure:** audit records use a fixed schema and omit secret and
  user-controlled values.
- **Input abuse:** input length, argument count, path components, and command
  syntax are bounded or validated.

### Limitations and residual risks

Zero-overwrite deletion is best-effort, not a guarantee of physical erasure.
Copy-on-write filesystems, SSD wear leveling, journaling, snapshots, backups,
open file descriptors, and storage-controller behavior may preserve old
contents. Stronger guarantees require storage-level encryption and lifecycle
controls outside this application.

The program uses the invoking operating-system account for filesystem
permissions and stores its account file and audit log in the current working
directory. It is not designed for hostile concurrent processes running as the
same user; filesystem races between same-user processes cannot be eliminated
completely with this interface. Anyone able to read the account file can
attempt offline password guessing, so users should select a strong password.
The logged-in password remains in process memory for the session because it is
used to derive per-file encryption keys.

Operational logs are local and can be deleted or modified by the same
operating-system user. They provide useful event history but are not
tamper-proof forensic records. The project does not claim resistance to a
compromised host, privileged attacker, memory inspection, or denial of service.

### Verification

The automated integration suite covers password failure and access denial,
binary encryption/decryption round trips, destination non-overwrite, modified
ciphertext rejection without plaintext publication, traversal and symlink
rejection, overwrite-before-unlink behavior, and the private structured log's
absence of the password. Run it with `make test`.

## 4. Conclusion

The Checkpoint 3 implementation provides a working authenticated file manager,
authenticated encryption, bounded input handling, managed-directory
confinement, private structured event logging, and focused integration tests.
The most important remaining caveats are the inherent limits of file
overwrite-based deletion, dependence on the local operating-system account,
and lack of protection from hostile processes with the same account privileges.
These limits are documented rather than overstated.
