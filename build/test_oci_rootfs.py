"""Tests of build/oci-rootfs.py's layer extraction (python3 -m unittest discover -s build -p 'test_*.py').
They run as any user: no owners are kept."""

import gzip
import hashlib
import importlib.util
import io
import json
import os
import stat
import tarfile
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location("oci_rootfs", os.path.join(os.path.dirname(__file__), "oci-rootfs.py"))
oci = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(oci)

T = 1700000000


def layer(path, entries):
    """A tar.gz layer at path from (name, kind, extra) tuples: kind f (extra = bytes), d, l (symlink
    target), h (hard link target), p (FIFO); extra mode via a 4th element."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for item in entries:
            name, kind, extra = item[:3]
            info = tarfile.TarInfo(name)
            info.mtime = T
            info.mode = item[3] if len(item) > 3 else (0o755 if kind == "d" else 0o644)
            data = None
            if kind == "f":
                data = extra
                info.size = len(data)
            elif kind == "d":
                info.type = tarfile.DIRTYPE
            elif kind == "l":
                info.type, info.linkname = tarfile.SYMTYPE, extra
            elif kind == "h":
                info.type, info.linkname = tarfile.LNKTYPE, extra
            elif kind == "p":
                info.type = tarfile.FIFOTYPE
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    with open(path, "wb") as f:
        f.write(gzip.compress(buf.getvalue(), mtime=0))
    return path


class Extract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.root = os.path.join(self.dir, "root")
        os.mkdir(self.root)
        self.outside = os.path.join(self.dir, "outside")
        os.mkdir(self.outside, 0o755)
        self.n = 0

    def tearDown(self):
        for base, dirs, _ in os.walk(self.dir):
            for d in dirs:
                p = os.path.join(base, d)
                if not os.path.islink(p):
                    os.chmod(p, 0o755)
        self.tmp.cleanup()

    def apply(self, entries):
        self.n += 1
        oci.apply_layer(self.root, layer(os.path.join(self.dir, f"l{self.n}.tar.gz"), entries))

    def path(self, rel):
        return os.path.join(self.root, rel)

    def test_entries_modes_and_times(self):
        self.apply([("usr", "d", None), ("usr/bin", "d", None, 0o555), ("usr/bin/tool", "f", b"x", 0o4755),
                    ("usr/bin/data", "f", b"y", 0o2640), ("usr/link", "l", "bin/tool"), ("usr/hard", "h", "usr/bin/tool")])
        st = os.stat(self.path("usr/bin/tool"))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o755)  # set-user-ID removed
        self.assertEqual(stat.S_IMODE(os.stat(self.path("usr/bin/data")).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(self.path("usr/bin")).st_mode), 0o555)
        self.assertEqual(st.st_mtime, T)
        self.assertEqual(os.stat(self.path("usr/bin")).st_mtime, T)
        self.assertEqual(os.readlink(self.path("usr/link")), "bin/tool")
        self.assertEqual(os.stat(self.path("usr/hard")).st_ino, st.st_ino)

    def test_whiteouts_hide_lower_layers_only(self):
        self.apply([("a", "d", None), ("a/lower", "f", b"1"), ("a/kept", "f", b"1")])
        self.apply([("a/new", "f", b"2"), ("a/.wh.lower", "f", b""), ("a/.wh.new", "f", b"")])
        self.assertFalse(os.path.lexists(self.path("a/lower")))
        self.assertTrue(os.path.exists(self.path("a/new")))  # its own layer's whiteout does not hide it
        self.assertTrue(os.path.exists(self.path("a/kept")))

    def test_opaque_directory(self):
        self.apply([("e", "d", None), ("e/old", "f", b"1"), ("e/sub", "d", None), ("e/sub/x", "f", b"1")])
        self.apply([("e/keep", "f", b"2"), ("e/.wh..wh..opq", "f", b"")])
        self.assertEqual(sorted(os.listdir(self.path("e"))), ["keep"])

    def test_replacing_a_file_with_a_directory_and_back(self):
        self.apply([("x", "f", b"1"), ("y", "d", None), ("y/z", "f", b"1")])
        self.apply([("x", "d", None), ("x/in", "f", b"2"), ("y", "f", b"3")])
        self.assertTrue(os.path.isdir(self.path("x")))
        with open(self.path("y"), "rb") as f:
            self.assertEqual(f.read(), b"3")

    def test_directory_modes_never_follow_a_link(self):
        # A directory, then a symbolic link of the same name to a directory outside the root.
        self.apply([("d", "d", None, 0o777), ("d", "l", self.outside)])
        self.assertEqual(stat.S_IMODE(os.stat(self.outside).st_mode), 0o755)
        # A directory whose parent is then replaced by a link.
        self.apply([("p", "d", None), ("p/c", "d", None, 0o777), ("p", "l", self.outside)])
        self.assertEqual(stat.S_IMODE(os.stat(self.outside).st_mode), 0o755)
        self.assertEqual(os.listdir(self.outside), [])

    def test_attributes_never_follow_a_link(self):
        os.symlink(self.outside, self.path("lnk"))
        member = tarfile.TarInfo("lnk")
        member.type, member.mode, member.mtime = tarfile.DIRTYPE, 0o777, T
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError):
                oci._set_attributes(fd, "lnk", member)
        finally:
            os.close(fd)
        self.assertEqual(stat.S_IMODE(os.stat(self.outside).st_mode), 0o755)

    def test_refusals(self):
        self.apply([("lnk", "l", self.outside), ("f", "f", b"1")])
        cases = {
            "write through a link": [("lnk/inside", "f", b"x")],
            "whiteout through a link": [("lnk/.wh.inside", "f", b"")],
            "hard link through a link": [("h", "h", "lnk/x")],
            "hard link to a directory": [("h2", "h", "lnk")],
            "absolute path": [("/etc/passwd", "f", b"x")],
            "dot-dot": [("a/../../x", "f", b"x")],
            "empty whiteout": [("dir/.wh.", "f", b"")],
            "nested whiteout name": [(".wh..wh.x", "f", b"")],
            "fifo": [("fifo", "p", None)],
            "file as a parent": [("f/x", "f", b"x")],
        }
        for name, entries in cases.items():
            with self.subTest(name), self.assertRaises(oci.LayerError):
                self.apply(entries)
        self.assertEqual(os.listdir(self.outside), [])

    def test_extract_checks_every_blob(self):
        blob = layer(os.path.join(self.dir, "blob.tar.gz"), [("a", "f", b"1")])
        with open(blob, "rb") as f:
            raw = f.read()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        blobs = os.path.join(self.dir, "blobs")
        os.mkdir(blobs)
        manifest = json.dumps({"config": {"digest": "sha256:" + "c" * 64},
                               "layers": [{"digest": digest, "size": len(raw), "mediaType": oci.LAYER_TYPES[0]}]}).encode()
        with open(os.path.join(blobs, "manifest.json"), "wb") as f:
            f.write(manifest)
        lock = {"schema": oci.SCHEMA, "registry": "r", "repository": "x/y", "tag": "t", "index_digest": "sha256:" + "a" * 64,
                "platform": "linux/amd64", "manifest_digest": "sha256:" + hashlib.sha256(manifest).hexdigest(),
                "config_digest": "sha256:" + "c" * 64,
                "layers": [{"digest": digest, "size": len(raw), "media_type": oci.LAYER_TYPES[0]}], "source": {}}
        lock_path = os.path.join(self.dir, "lock.json")
        with open(lock_path, "w") as f:
            json.dump(lock, f)
        args = type("A", (), {"lock": lock_path, "blobs": blobs})
        with open(os.path.join(blobs, digest.split(":")[1]), "wb") as f:
            f.write(raw[:-1] + bytes([raw[-1] ^ 1]))  # another blob under the digest's name
        args.root = os.path.join(self.dir, "r1")
        with self.assertRaises(SystemExit):
            oci.cmd_extract(args)
        with open(os.path.join(blobs, digest.split(":")[1]), "wb") as f:
            f.write(raw)
        args.root = os.path.join(self.dir, "r2")
        oci.cmd_extract(args)
        self.assertTrue(os.path.exists(os.path.join(args.root, "a")))


if __name__ == "__main__":
    unittest.main()
