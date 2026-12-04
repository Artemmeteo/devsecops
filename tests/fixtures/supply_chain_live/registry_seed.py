"""Publish deterministic package metadata as image layers to the isolated test registry."""

import gzip
import hashlib
import http.client
import io
import json
import ssl
import tarfile
import zipfile
from urllib.parse import urlsplit

HOST = "registry.supply-chain.test:5000"
OCI = "application/vnd.oci.image."
DOCKER = "application/vnd.docker."
RAW_MARKER = "raw-inventory-live12"


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def descriptor(data, media):
    return {
        "mediaType": media,
        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


def layer(arch):
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as archive:
        for path, content in {
            "META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n",
            "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": (
                "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"
            ),
        }.items():
            archive.writestr(zipfile.ZipInfo(path), content)
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, data in {
            "etc/debian_version": b"12.5\n",
            "var/lib/dpkg/status": (
                f"Package: libssl3\nVersion: 3.0.9-1\nStatus: install ok installed\n"
                f"Architecture: {arch}\nSource: openssl\n\n"
            ).encode(),
            f"opt/{RAW_MARKER}/log4j-core-2.14.1.jar": jar.getvalue(),
        }.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return result.getvalue()


class Registry:
    def __init__(self, repository):
        self.repo = "/v2/" + repository
        context = ssl.create_default_context(cafile="/etc/ssl/certs/supply-chain-registry-ca.crt")
        self.conn = http.client.HTTPSConnection(HOST, context=context, timeout=10)

    def put_blob(self, data, media):
        desc = descriptor(data, media)
        self.conn.request("POST", self.repo + "/blobs/uploads/", body=b"")
        response = self.conn.getresponse()
        location = urlsplit(response.getheader("Location", ""))
        response.read()
        assert response.status == 202 and location.netloc in ("", HOST)
        path = location.path + "?" + (location.query + "&" if location.query else "")
        self.conn.request(
            "PUT",
            path + "digest=" + desc["digest"],
            data,
            {"Content-Type": "application/octet-stream"},
        )
        response = self.conn.getresponse()
        response.read()
        assert response.status == 201
        return desc

    def put_manifest(self, body):
        data = encode(body)
        desc = descriptor(data, body["mediaType"])
        self.conn.request(
            "PUT",
            self.repo + "/manifests/" + desc["digest"],
            data,
            {"Content-Type": body["mediaType"]},
        )
        response = self.conn.getresponse()
        response.read()
        assert (
            response.status == 201 and response.getheader("Docker-Content-Digest") == desc["digest"]
        )
        return desc

    def image(self, arch, manifest_type, config_type, layer_type):
        data = layer(arch)
        config = {
            "architecture": arch,
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [descriptor(data, "")["digest"]]},
        }
        # A stored gzip stream is identical across zlib versions.
        compressed = gzip.compress(data, compresslevel=0, mtime=0)
        return self.put_manifest(
            {
                "schemaVersion": 2,
                "mediaType": manifest_type,
                "config": self.put_blob(encode(config), config_type),
                "layers": [self.put_blob(compressed, layer_type)],
            }
        )


def main():
    registry = Registry("test/packages")
    children = []
    for arch in ("amd64", "arm64"):
        child = registry.image(
            arch, OCI + "manifest.v1+json", OCI + "config.v1+json", OCI + "layer.v1.tar+gzip"
        )
        children.append({**child, "platform": {"os": "linux", "architecture": arch}})
    index = registry.put_manifest(
        {"schemaVersion": 2, "mediaType": OCI + "index.v1+json", "manifests": children}
    )
    docker = registry.image(
        "arm64",
        DOCKER + "distribution.manifest.v2+json",
        DOCKER + "container.image.v1+json",
        DOCKER + "image.rootfs.diff.tar.gzip",
    )
    # The policy test must reject a manifest that actually exists in this registry.
    denied = Registry("ungranted/packages").image(
        "arm64",
        DOCKER + "distribution.manifest.v2+json",
        DOCKER + "container.image.v1+json",
        DOCKER + "image.rootfs.diff.tar.gzip",
    )
    assert denied == docker
    print(
        json.dumps(
            {"index": index["digest"], "arm64": children[1]["digest"], "docker": docker["digest"]}
        )
    )


if __name__ == "__main__":
    main()
