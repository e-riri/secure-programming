# Secure File Manager — Checkpoint 3 Report Draft

## 1. Introduction

I developed this C17 command-line file manager for the ICS0022 Secure
Programming course. It runs on Linux and provides account setup and login,
directory listing, file reading and creation, directory creation, file
deletion, and file encryption and decryption. Files can only be managed inside
the `./managed` directory under the directory where the program is started.

The source code and tests are in the
[GitHub repository](https://github.com/e-riri/secure-programming).

### How the program is organised

```text
                +--------------+
                | User         |
                +------+-------+
                       |
                       v
          +--------------------------+       +----------------+
          | CLI and input checks     | <---> | Account file   |
          +------------+-------------+       +----------------+
                       | after login
                       v
          +--------------------------+       +----------------+
          | File operations          | ----> | managed/       |
          +---+------------------+---+       +----------------+
              |                  |
              v                  v
       +--------------+   +-------------+
       | OpenSSL for  |   | Audit log   |
       | encryption   |   +-------------+
       +------+-------+
              |
              +--------------------------> managed/
```

The file commands are available only after a successful login. The diagram
shows the main parts of the program and how they connect.

## 2. Implementation

The program is written in C and uses Linux/POSIX file operations and OpenSSL
for encryption. The main commands are listed in the [README](../README.md).

### Login and password handling

The program asks for the password without showing it on the terminal. It
stores a salted password check in `.file-manager.auth`, rather than the
password itself. Passwords and temporary encryption data are cleared from
memory when they are no longer needed. The password stays in memory during a
logged-in session so the program can encrypt and decrypt files.

This version has one local account for each working directory. Every file
command requires a successful login.

### File operations and input

The program checks commands, limits input sizes, and checks file paths before
using them. Paths must stay inside `./managed`; absolute paths, `..` path
components, and symbolic links are rejected. The program does not run shell
commands to handle file names.

Files are created without replacing existing files. Encryption and decryption
use a temporary file and do not publish it as the destination if the operation
fails.

Encryption uses AES-256-GCM. Each encrypted file gets a random salt and a
one-time value called a nonce. The key is derived from the logged-in password.
When a file is decrypted, the program checks that it has not been changed. If
that check fails, it does not publish the plaintext file.

When deleting a file, the program writes zeroes over its current contents,
flushes the file, and then removes it. Copy and move were mentioned in the
early design, but I did not implement them for this checkpoint. The listed
Checkpoint 3 requirements focus on the operations described above.

### Logs and errors

The program writes a private log file named `.file-manager.log`. It records
events such as login attempts and file operations, along with the time and
result. It does not record passwords, encryption keys, file contents, or file
paths. Operational errors shown to the user are kept general and do not
include low-level system details.

## 3. Security Analysis

The program checks paths to prevent users from reaching files outside the
managed directory. It does not follow symbolic links when opening files and
directories. File operations are blocked until the user logs in, and new
files are not allowed to replace existing ones by accident.

Encrypted files are checked when decrypted. A changed or damaged file fails
the check, and the program does not publish the resulting plaintext. The log
is private to the account running the program and does not include secret
values.

There are some limits. Writing zeroes before deleting a file cannot guarantee
that every copy of the old data is gone. Some storage devices and filesystems
may keep old copies. Also, this program is designed for one local account per
working directory, not for several users sharing the same file manager. The
same operating-system user can also change or remove the local log.

## 4. Test Results

I ran `make test` in the project Linux environment. All 9 integration tests
passed. The tests cover login failures, input and path checks, encryption and
decryption, changed encrypted files, deletion, and checking that the password
does not appear in the log.

## 5. Conclusion

The Checkpoint 3 version provides the file operations, login, encryption,
input checks, logging, and tests described in this report. Copy and move are
not included. The tests passed, and the report also notes limits such as the
fact that overwriting a deleted file cannot guarantee that all copies are
removed.
