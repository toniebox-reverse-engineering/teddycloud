"""
A failed delete says why it failed: the web UI shows the text to the user.

Run via: make test_py TESTS=delete_message
"""

import unittest

from test_hardening import BASE_DIR, Base, request

LIBRARY = BASE_DIR / "data" / "library"


class DeleteMessage(Base):
    def test_directory(self):
        folder = LIBRARY / "__delete_me"
        folder.mkdir(exist_ok=True)
        (folder / "file.txt").write_text("x")
        # the web UI deletes directories with fileDelete
        for api in ("/api/fileDelete", "/api/dirDelete"):
            with self.subTest(api=api):
                status, text = request("POST", f"{api}?special=library", "/__delete_me")
                self.assertEqual(status, 500)
                self.assertIn("Directory not empty", text)
        self.assertTrue((folder / "file.txt").exists())

        (folder / "file.txt").unlink()
        self.assertEqual(request("POST", "/api/fileDelete?special=library", "/__delete_me"), (200, "OK"))
        self.assertFalse(folder.exists())

    def test_missing(self):
        for api in ("/api/fileDelete", "/api/dirDelete"):
            with self.subTest(api=api):
                status, text = request("POST", f"{api}?special=library", "/__not_there")
                self.assertEqual(status, 500)
                self.assertIn("No such file or directory", text)


if __name__ == "__main__":
    unittest.main()
