import json
import os
import pty
import select
import tempfile
import time
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROGRAM = os.path.join(ROOT, "file-manager")
PASSWORD = "correct horse battery staple"


class FileManager:
    def __init__(self, directory):
        self.directory = directory
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(directory)
            os.execv(PROGRAM, [PROGRAM])
        self.buffer = bytearray()
        self.read_until(b"locked> ")

    def read_until(self, marker):
        deadline = time.monotonic() + 8
        while marker not in self.buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(
                    f"Did not receive {marker!r}; output was {bytes(self.buffer)!r}"
                )
            ready, _, _ = select.select([self.fd], [], [], remaining)
            if not ready:
                continue
            try:
                chunk = os.read(self.fd, 4096)
            except OSError:
                chunk = b""
            if not chunk:
                raise AssertionError(f"Program exited; output was {bytes(self.buffer)!r}")
            self.buffer.extend(chunk)
        end = self.buffer.index(marker) + len(marker)
        result = bytes(self.buffer[:end])
        del self.buffer[:end]
        return result

    def send(self, value):
        os.write(self.fd, value.encode() + b"\n")

    def command(self, value, prompt=b"file-manager> "):
        self.send(value)
        return self.read_until(prompt)

    def setup(self, password=PASSWORD):
        self.password = password
        self.send("setup")
        self.read_until(b"New password (at least 8 characters): ")
        self.send(password)
        self.read_until(b"Confirm password: ")
        self.send(password)
        return self.read_until(b"locked> ")

    def login(self, password=PASSWORD):
        self.send("login")
        self.read_until(b"Password: ")
        self.send(password)
        prompt = b"file-manager> " if password == self.password else b"locked> "
        return self.read_until(prompt)

    def close(self):
        try:
            os.write(self.fd, b"exit\n")
            os.waitpid(self.pid, 0)
        finally:
            os.close(self.fd)


class FileManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = FileManager(self.temp.name)

    def tearDown(self):
        self.app.close()
        self.temp.cleanup()

    def authenticate(self):
        self.app.setup()
        output = self.app.login()
        self.assertIn(b"Login successful.", output)

    def test_authentication_failure_denies_file_operations(self):
        self.app.setup()
        output = self.app.login("incorrect password")
        self.assertIn(b"Authentication failed.", output)
        output = self.app.command("list", prompt=b"locked> ")
        self.assertIn(b"Log in before using file commands.", output)
        self.assertIn(b"locked> ", output)

    def test_overlong_password_is_consumed_and_rejected(self):
        self.app.send("setup")
        self.app.read_until(b"New password (at least 8 characters): ")
        self.app.send("x" * 300)
        output = self.app.read_until(b"locked> ")
        self.assertNotIn(b"Account created.", output)
        self.assertFalse(os.path.exists(os.path.join(self.temp.name, ".file-manager.auth")))
        self.app.send("login")
        output = self.app.read_until(b"locked> ")
        self.assertIn(b"No account found.", output)

    def test_encryption_round_trip_and_no_overwrite(self):
        self.authenticate()
        data = bytes(range(256)) * 600 + b"\x00tail"
        managed = os.path.join(self.temp.name, "managed")
        with open(os.path.join(managed, "plain.bin"), "wb") as stream:
            stream.write(data)

        encrypted = self.app.command("encrypt plain.bin secret.bin")
        self.assertIn(b"Encryption complete", encrypted)
        with open(os.path.join(managed, "secret.bin"), "rb") as stream:
            ciphertext = stream.read()
        self.assertEqual(ciphertext[:4], b"SFM1")
        self.assertEqual(len(ciphertext), len(data) + 48)
        self.app.command("decrypt secret.bin restored.bin")
        with open(os.path.join(managed, "restored.bin"), "rb") as stream:
            self.assertEqual(stream.read(), data)

        output = self.app.command("encrypt plain.bin secret.bin")
        self.assertIn(b"Operation failed.", output)
        with open(os.path.join(managed, "secret.bin"), "rb") as stream:
            self.assertEqual(stream.read(), ciphertext)

    def test_tampered_ciphertext_is_not_published(self):
        self.authenticate()
        managed = os.path.join(self.temp.name, "managed")
        with open(os.path.join(managed, "plain"), "wb") as stream:
            stream.write(b"authenticated content")
        self.app.command("encrypt plain encrypted")
        encrypted_path = os.path.join(managed, "encrypted")
        with open(encrypted_path, "r+b") as stream:
            stream.seek(-1, os.SEEK_END)
            original = stream.read(1)
            stream.seek(-1, os.SEEK_END)
            stream.write(bytes([original[0] ^ 1]))

        output = self.app.command("decrypt encrypted recovered")
        self.assertIn(b"Authentication failed.", output)
        self.assertFalse(os.path.exists(os.path.join(managed, "recovered")))
        self.assertFalse(any(name.startswith(".sfm-") for name in os.listdir(managed)))

    def test_path_validation_rejects_traversal_and_symlinks(self):
        self.authenticate()
        outside = os.path.join(self.temp.name, "outside")
        with open(outside, "w", encoding="utf-8") as stream:
            stream.write("untouched")
        managed = os.path.join(self.temp.name, "managed")
        os.symlink(outside, os.path.join(managed, "link"))

        self.assertIn(b"Operation failed.", self.app.command("read ../outside"))
        self.assertIn(b"Operation failed.", self.app.command("create link/overwrite"))
        with open(outside, encoding="utf-8") as stream:
            self.assertEqual(stream.read(), "untouched")
        self.assertFalse(os.path.exists(os.path.join(managed, "overwrite")))

    def test_delete_overwrites_regular_file_before_unlink(self):
        self.authenticate()
        path = os.path.join(self.temp.name, "managed", "to-delete")
        content = b"secret bytes that should be overwritten" * 100
        with open(path, "wb") as stream:
            stream.write(content)
        held = open(path, "rb")

        output = self.app.command("delete to-delete")
        self.assertIn(b"Deleted: to-delete", output)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(held.read(), b"\x00" * len(content))
        held.close()

    def test_audit_log_is_structured_private_and_contains_no_password(self):
        self.app.setup()
        self.app.login()
        self.app.command("create safe-file")

        log_path = os.path.join(self.temp.name, ".file-manager.log")
        with open(log_path, encoding="utf-8") as stream:
            records = [json.loads(line) for line in stream]
        self.assertTrue(any(record["event"] == "authentication" for record in records))
        self.assertTrue(any(record["event"] == "create" for record in records))
        self.assertTrue(all(set(record) == {"time", "uid", "event", "result"} for record in records))
        with open(log_path, encoding="utf-8") as stream:
            self.assertNotIn(PASSWORD, stream.read())
        self.assertEqual(os.stat(log_path).st_mode & 0o777, 0o600)

    def test_parser_rejects_unmatched_quotes(self):
        self.authenticate()
        output = self.app.command('create "unfinished')
        self.assertIn(b"Invalid command line", output)
        self.assertFalse(os.path.exists(os.path.join(self.temp.name, "managed", "unfinished")))

    def test_delete_refuses_files_with_multiple_hard_links(self):
        self.authenticate()
        managed = os.path.join(self.temp.name, "managed")
        path = os.path.join(managed, "linked")
        alias = os.path.join(managed, "alias")
        with open(path, "wb") as stream:
            stream.write(b"preserve")
        os.link(path, alias)

        output = self.app.command("delete linked")
        self.assertIn(b"Operation failed.", output)
        with open(path, "rb") as stream:
            self.assertEqual(stream.read(), b"preserve")
        self.assertTrue(os.path.exists(alias))


if __name__ == "__main__":
    unittest.main()
