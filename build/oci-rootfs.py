#!/usr/bin/env python3
"""A container image's root filesystem, pinned by digest, for an image variant (searxng).

    oci-rootfs.py lock    --image REGISTRY/REPO:TAG --platform linux/amd64 -o LOCK   (maintainers: pin a tag)
    oci-rootfs.py fetch   --lock LOCK --blobs DIR                                    (download and verify)
    oci-rootfs.py extract --lock LOCK --blobs DIR --root DIR                         (apply the layers, as root)

`fetch` reads the platform manifest by the digest in the lock, checks that it names exactly the
lock's config and layers, and keeps each blob only when its SHA-256 is its digest: what a registry
serves can change nothing in the image. `extract` checks every blob again and applies the layers in
order: first a layer's whiteouts and opaque directories to the layers below it, then its entries,
each with its mode (set-user-ID and set-group-ID bits removed) and modification time; owners are
not kept (mkosi's copy into the image makes every file root's). Two builders get the same tree. It
takes regular files, directories, symbolic links and hard links only, refuses absolute paths, `..`
and any operation through a symbolic link (every path is opened component by component with
O_NOFOLLOW). Standard library only (Python 3.11 or later).
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import urllib.parse
import urllib.request

SCHEMA = "chutes.oci-rootfs-lock.v1"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
LAYER_TYPES = ("application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.docker.image.rootfs.diff.tar.gzip")
MAX_MANIFEST = 4 * 1024 * 1024
MAX_BLOB = 2 * 1024 * 1024 * 1024
WHITEOUT = ".wh."
OPAQUE = ".wh..wh..opq"


def fail(text):
    sys.exit(f"oci-rootfs: {text}")


class _NoRedirectAuth(urllib.request.HTTPRedirectHandler):
    """Registries redirect blob reads to their storage: follow https only, and never send the
    registry's bearer token to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            fail(f"a redirect to a non-https URL ({code})")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


_opener = urllib.request.build_opener(_NoRedirectAuth())


def _get(url, headers, limit):
    req = urllib.request.Request(url, headers={"User-Agent": "oci-rootfs/1", **headers})
    with _opener.open(req, timeout=120) as resp:
        data = resp.read(limit + 1)
        if len(data) > limit:
            fail(f"{url}: more than {limit} bytes")
        return data, resp.headers.get("Content-Type", "").split(";")[0].strip()


def _token(registry, repository):
    """An anonymous pull token (registries that answer 401 to anonymous reads hand one out)."""
    url = f"https://{registry}/token?scope=repository:{repository}:pull&service={registry}"
    raw, _ = _get(url, {}, 65536)
    value = json.loads(raw)
    return value.get("token") or value.get("access_token")


class Registry:
    def __init__(self, registry, repository):
        self.registry, self.repository = registry, repository
        self.auth = {"Authorization": f"Bearer {_token(registry, repository)}"}

    def manifest(self, reference, accept):
        url = f"https://{self.registry}/v2/{self.repository}/manifests/{reference}"
        return _get(url, {**self.auth, "Accept": ", ".join(accept)}, MAX_MANIFEST)

    def blob(self, digest, dest, size):
        url = f"https://{self.registry}/v2/{self.repository}/blobs/{digest}"
        req = urllib.request.Request(url, headers={"User-Agent": "oci-rootfs/1", **self.auth})
        h = hashlib.sha256()
        written = 0
        tmp = dest + ".part"
        with _opener.open(req, timeout=120) as resp, open(tmp, "wb") as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                written += len(chunk)
                if written > size:
                    fail(f"{digest}: more than its {size} bytes")
                h.update(chunk)
                out.write(chunk)
        if written != size or "sha256:" + h.hexdigest() != digest:
            os.unlink(tmp)
            fail(f"{digest}: the registry served other bytes")
        os.replace(tmp, dest)


def _sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def load_lock(path):
    with open(path, "rb") as f:
        lock = json.load(f)
    keys = {"schema", "registry", "repository", "tag", "index_digest", "platform", "manifest_digest", "config_digest",
            "layers", "source"}
    if not isinstance(lock, dict) or set(lock) != keys or lock["schema"] != SCHEMA:
        fail("the lock is not a chutes.oci-rootfs-lock.v1 document")
    for name in ("index_digest", "manifest_digest", "config_digest"):
        if not DIGEST.fullmatch(lock[name]):
            fail(f"the lock's {name} is not sha256:<64 hex>")
    layers = lock["layers"]
    if not isinstance(layers, list) or not 1 <= len(layers) <= 64:
        fail("the lock names 1 to 64 layers")
    for layer in layers:
        if (not isinstance(layer, dict) or set(layer) != {"digest", "size", "media_type"}
                or not DIGEST.fullmatch(layer["digest"]) or type(layer["size"]) is not int
                or not 0 < layer["size"] <= MAX_BLOB or layer["media_type"] not in LAYER_TYPES):
            fail("a layer of the lock is malformed")
    return lock


def check_manifest(lock, raw):
    """The manifest the lock pins names exactly the lock's config and layers."""
    if _sha256(raw) != lock["manifest_digest"]:
        fail("the manifest is not the one the lock pins")
    value = json.loads(raw)
    config = value.get("config") or {}
    layers = [{"digest": item.get("digest"), "size": item.get("size"), "media_type": item.get("mediaType")}
              for item in value.get("layers") or []]
    if config.get("digest") != lock["config_digest"] or layers != lock["layers"]:
        fail("the manifest's config or layers differ from the lock")


def cmd_lock(args):
    ref = args.image
    registry, _, rest = ref.partition("/")
    repository, _, tag = rest.rpartition(":")
    if not registry or not repository or not tag:
        fail("--image is REGISTRY/REPOSITORY:TAG")
    reg = Registry(registry, repository)
    raw, kind = reg.manifest(tag, INDEX_TYPES + MANIFEST_TYPES)
    if kind not in INDEX_TYPES:
        fail(f"{ref} is not a multi-platform index ({kind})")
    os_name, arch = args.platform.split("/")
    wanted = [m for m in json.loads(raw)["manifests"]
              if m.get("platform", {}).get("os") == os_name and m.get("platform", {}).get("architecture") == arch
              and not m.get("platform", {}).get("variant")]
    if len(wanted) != 1:
        fail(f"{ref} has no single {args.platform} manifest")
    mraw, _ = reg.manifest(wanted[0]["digest"], MANIFEST_TYPES)
    if _sha256(mraw) != wanted[0]["digest"]:
        fail("the platform manifest is not the digest the index lists")
    manifest = json.loads(mraw)
    config = manifest["config"]
    lock = {
        "schema": SCHEMA,
        "registry": registry,
        "repository": repository,
        "tag": tag,
        "index_digest": _sha256(raw),
        "platform": args.platform,
        "manifest_digest": _sha256(mraw),
        "config_digest": config["digest"],
        "layers": [{"digest": item["digest"], "size": item["size"], "media_type": item["mediaType"]}
                   for item in manifest["layers"]],
        "source": {},
    }
    craw, _ = _get(f"https://{registry}/v2/{repository}/blobs/{config['digest']}", reg.auth, MAX_MANIFEST)
    if _sha256(craw) != config["digest"]:
        fail("the config blob is not its digest")
    labels = (json.loads(craw).get("config") or {}).get("Labels") or {}
    lock["source"] = {name: labels[key] for name, key in (("url", "org.opencontainers.image.source"),
                                                          ("revision", "org.opencontainers.image.revision"),
                                                          ("version", "org.opencontainers.image.version"),
                                                          ("licenses", "org.opencontainers.image.licenses"))
                      if key in labels}
    with open(args.output, "w") as f:
        f.write(json.dumps(lock, indent=1) + "\n")
    print(f"{args.output}: {ref} {args.platform} = {lock['manifest_digest']}")


def cmd_fetch(args):
    lock = load_lock(args.lock)
    os.makedirs(args.blobs, exist_ok=True)
    reg = Registry(lock["registry"], lock["repository"])
    raw, _ = reg.manifest(lock["manifest_digest"], MANIFEST_TYPES)
    check_manifest(lock, raw)
    with open(os.path.join(args.blobs, "manifest.json"), "wb") as f:
        f.write(raw)
    for layer in lock["layers"]:
        dest = os.path.join(args.blobs, layer["digest"].split(":")[1])
        if os.path.exists(dest) and _file_digest(dest) == layer["digest"]:
            continue
        reg.blob(layer["digest"], dest, layer["size"])
    print(f"{args.blobs}: {len(lock['layers'])} layers of {lock['repository']}@{lock['manifest_digest']}")


def _file_digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return "sha256:" + h.hexdigest()


class LayerError(Exception):
    pass


def _clean(name):
    """A layer entry's path relative to the root as its components, or [] for the root itself;
    refuses absolute paths and `..`."""
    if name.startswith("/"):
        raise LayerError(f"an absolute path in a layer: {name!r}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise LayerError(f"a '..' in a layer path: {name!r}")
    return parts


DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Tree:
    """The root being built, every operation relative to a directory opened without following a
    symbolic link."""

    def __init__(self, root):
        self.fd = os.open(root, DIR_FLAGS)

    def close(self):
        os.close(self.fd)

    def parent(self, parts, create=False):
        """An fd of the directory holding parts[-1] (the caller closes it). A component that is a
        symbolic link, or not a directory, is refused; missing ones are made when create is set."""
        fd = os.dup(self.fd)
        try:
            for part in parts[:-1]:
                try:
                    nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    os.mkdir(part, 0o755, dir_fd=fd)
                    nxt = os.open(part, DIR_FLAGS, dir_fd=fd)
                except (NotADirectoryError, OSError) as exc:
                    if isinstance(exc, FileNotFoundError):
                        raise
                    raise LayerError(f"a layer path goes through a symbolic link or a file: {'/'.join(parts)!r}") from None
                os.close(fd)
                fd = nxt
            return fd
        except BaseException:
            os.close(fd)
            raise


def _lstat(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _remove(fd, name):
    st = _lstat(fd, name)
    if st is None:
        return
    if stat.S_ISDIR(st.st_mode):
        shutil.rmtree(name, dir_fd=fd)
    else:
        os.unlink(name, dir_fd=fd)


def _mode(member):
    return stat.S_IMODE(member.mode) & ~(stat.S_ISUID | stat.S_ISGID)


def _set_attributes(fd, name, member):
    """Mode and time of name in fd, through an fd opened without following a link (a symbolic
    link gets its time only)."""
    if member.issym():
        os.utime(name, (member.mtime, member.mtime), dir_fd=fd, follow_symlinks=False)
        return
    flags = (DIR_FLAGS if member.isdir() else os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    own = os.open(name, flags, dir_fd=fd)
    try:
        os.fchmod(own, _mode(member))
        os.utime(own, (member.mtime, member.mtime))
    finally:
        os.close(own)


def _whiteouts(tree, tar):
    """Pass 1: the layer's whiteouts and opaque directories, applied to the layers below (OCI: a
    whiteout never hides an entry of its own layer)."""
    for member in tar:
        parts = _clean(member.name)
        if not parts or not parts[-1].startswith(WHITEOUT):
            continue
        base = parts[-1]
        if base == OPAQUE:
            target = parts[:-1]
            if not target:
                raise LayerError("an opaque whiteout of the root")
            try:
                fd = tree.parent(target + ["x"])
            except FileNotFoundError:
                continue
            try:
                for entry in os.listdir(fd):
                    _remove(fd, entry)
            finally:
                os.close(fd)
            continue
        name = base[len(WHITEOUT):]
        if not name or name.startswith(WHITEOUT) or name in (".", ".."):
            raise LayerError(f"a malformed whiteout: {member.name!r}")
        try:
            fd = tree.parent(parts[:-1] + [name])
        except FileNotFoundError:
            continue
        try:
            _remove(fd, name)
        finally:
            os.close(fd)


def _entries(tree, tar):
    """Pass 2: the layer's entries; directory attributes last, once their contents are written."""
    dirs = []
    for member in tar:
        parts = _clean(member.name)
        if not parts or parts[-1].startswith(WHITEOUT):
            continue
        name = parts[-1]
        fd = tree.parent(parts, create=True)
        try:
            st = _lstat(fd, name)
            if st is not None and not (member.isdir() and stat.S_ISDIR(st.st_mode)):
                _remove(fd, name)
            if member.isdir():
                if st is None or not stat.S_ISDIR(st.st_mode):
                    os.mkdir(name, 0o700, dir_fd=fd)
                dirs.append((parts, member))
                continue
            if member.isreg():
                out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
                with os.fdopen(out, "wb") as dst, tar.extractfile(member) as src:
                    shutil.copyfileobj(src, dst)
            elif member.issym():
                os.symlink(member.linkname, name, dir_fd=fd)
            elif member.islnk():
                link = _clean(member.linkname)
                if not link:
                    raise LayerError(f"a hard link to the root: {member.name!r}")
                src_fd = tree.parent(link)
                try:
                    src = _lstat(src_fd, link[-1])
                    if src is None or not stat.S_ISREG(src.st_mode):
                        raise LayerError(f"a hard link to something other than a file: {member.name!r}")
                    os.link(link[-1], name, src_dir_fd=src_fd, dst_dir_fd=fd, follow_symlinks=False)
                finally:
                    os.close(src_fd)
                continue
            else:
                # Device nodes, FIFOs and the like have no place in an application's root.
                raise LayerError(f"a layer holds a special file: {member.name!r}")
            _set_attributes(fd, name, member)
        finally:
            os.close(fd)
    for parts, member in reversed(dirs):
        try:
            fd = tree.parent(parts)
        except (FileNotFoundError, LayerError):
            continue  # a later entry replaced a parent
        try:
            st = _lstat(fd, parts[-1])
            if st is not None and stat.S_ISDIR(st.st_mode):
                _set_attributes(fd, parts[-1], member)
        finally:
            os.close(fd)


def apply_layer(root, blob):
    tree = Tree(root)
    try:
        for step in (_whiteouts, _entries):
            with tarfile.open(blob, "r:gz") as tar:
                step(tree, tar)
    finally:
        tree.close()


def cmd_extract(args):
    lock = load_lock(args.lock)
    with open(os.path.join(args.blobs, "manifest.json"), "rb") as f:
        check_manifest(lock, f.read())
    if os.path.lexists(args.root) and os.listdir(args.root):
        fail(f"{args.root} is not empty")
    os.makedirs(args.root, exist_ok=True)
    for layer in lock["layers"]:
        blob = os.path.join(args.blobs, layer["digest"].split(":")[1])
        if _file_digest(blob) != layer["digest"]:
            fail(f"{blob} is not {layer['digest']}")
        try:
            apply_layer(args.root, blob)
        except LayerError as exc:
            fail(str(exc))
    print(f"{args.root}: {lock['repository']}@{lock['manifest_digest']} ({len(lock['layers'])} layers)")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("lock")
    p.add_argument("--image", required=True)
    p.add_argument("--platform", default="linux/amd64")
    p.add_argument("-o", "--output", required=True)
    p = sub.add_parser("fetch")
    p.add_argument("--lock", required=True)
    p.add_argument("--blobs", required=True)
    p = sub.add_parser("extract")
    p.add_argument("--lock", required=True)
    p.add_argument("--blobs", required=True)
    p.add_argument("--root", required=True)
    args = parser.parse_args()
    {"lock": cmd_lock, "fetch": cmd_fetch, "extract": cmd_extract}[args.command](args)


if __name__ == "__main__":
    main()
