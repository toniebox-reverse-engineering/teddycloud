"""
Listing or downloading files only reads. A .json that is not a content json of teddyCloud was overwritten with one.

    make test_py TESTS=foreign_json
"""

import json
import unittest

from test_hardening import BASE_DIR, Base, request

LIBRARY = BASE_DIR / "data" / "library" / "__foreign"
TAG = BASE_DIR / "data" / "content" / "default" / "0A0B0C41"


class ForeignJson(Base):
    def test_library_json_is_not_changed(self):
        (LIBRARY / "sub").mkdir(parents=True, exist_ok=True)
        files = {LIBRARY / "plugin.json": '{"name": "mine"}', LIBRARY / "sub" / "list.json": "[1, 2]", LIBRARY / "broken.json": "{ no json"}
        for path, text in files.items():
            path.write_text(text)
        for request_path in (
            "/api/fileIndexV2?special=library&path=/__foreign",
            "/api/fileIndex?special=library&path=/__foreign",
            "/content/download/__foreign/plugin.json?special=library",
        ):
            request("GET", request_path)
            for path, text in files.items():
                with self.subTest(request=request_path, file=path.name):
                    self.assertEqual(path.read_text(), text)

    def test_rename_model_in_old_content_json(self):
        TAG.mkdir(exist_ok=True)
        tag = TAG / "500304E0.json"
        tag.write_text(json.dumps({"live": True, "source": "", "tonie_model": "foreign-1", "_version": 4}))
        headers = {"Content-Type": "application/json"}
        model = {"model": "foreign-1", "series": "S", "audio_id": [999941], "hash": [f"{999941:040x}"], "title": "t", "tracks": ["a"], "pic": ""}
        status, text = request("POST", "/api/toniesCustomJsonUpsert", json.dumps([model]), headers)
        self.assertEqual(status, 200, text)
        status, text = request("POST", "/api/toniesCustomJsonRename", json.dumps({"fromModel": "foreign-1", "toModel": "foreign-2"}), headers)
        self.assertEqual(status, 200, text)
        content = json.loads(tag.read_text())
        self.assertEqual((content["tonie_model"], content["live"]), ("foreign-2", True))


if __name__ == "__main__":
    unittest.main()
