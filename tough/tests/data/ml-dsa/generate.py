"""Create a small TUF repository whose metadata is signed with ML-DSA keys (TAP 21).

Usage: python gen_ml_dsa_repo.py <output directory>
"""

import sys
from datetime import datetime, timezone
from pathlib import Path

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer

out = Path(sys.argv[1])
(out / "metadata").mkdir(parents=True)
(out / "targets").mkdir()

expires = datetime(2100, 1, 1, tzinfo=timezone.utc)
data = b"This is a target file in a repository signed with ML-DSA keys.\n"
(out / "targets" / "file.txt").write_bytes(data)

# One role for each parameter set, and two of them share a key.
signers = {
    "root": CryptoSigner.generate_mldsa(scheme="ml-dsa-87/1"),
    "targets": CryptoSigner.generate_mldsa(scheme="ml-dsa-65/1"),
    "snapshot": CryptoSigner.generate_mldsa(scheme="ml-dsa-44/1"),
}
signers["timestamp"] = signers["snapshot"]

root = Root(expires=expires, consistent_snapshot=False)
for role, signer in signers.items():
    root.add_key(signer.public_key, role)

targets = Targets(expires=expires)
targets.targets["file.txt"] = TargetFile.from_data("file.txt", data, ["sha256"])

roles = {
    "root": Metadata(root),
    "targets": Metadata(targets),
    "snapshot": Metadata(Snapshot(expires=expires, meta={"targets.json": MetaFile(1)})),
    "timestamp": Metadata(Timestamp(expires=expires, snapshot_meta=MetaFile(1))),
}
for role, metadata in roles.items():
    metadata.sign(signers[role])
    name = "1.root.json" if role == "root" else f"{role}.json"
    metadata.to_file(str(out / "metadata" / name), JSONSerializer(compact=False))
