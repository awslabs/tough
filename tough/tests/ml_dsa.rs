// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ML-DSA (FIPS 204) keys and signatures as defined by TAP 21. The repositories in `tests/data/ml-dsa-*` were
//! written by go-tuf v2.6.0 (see `tests/data/ml-dsa-65/README.md`).

use test_utils::{dir_url, read_to_end, test_data};
use tough::{RepositoryLoader, TargetName};

mod test_utils;

async fn load(name: &str) -> Result<tough::Repository, tough::error::Error> {
    let base = test_data().join(name);
    RepositoryLoader::new(
        &tokio::fs::read(base.join("metadata").join("1.root.json"))
            .await
            .unwrap(),
        dir_url(base.join("metadata")),
        dir_url(base.join("targets")),
    )
    .load()
    .await
}

async fn target(repo: &tough::Repository) -> Vec<u8> {
    let name = TargetName::new("file.txt").unwrap();
    read_to_end(repo.read_target(&name).await.unwrap().unwrap()).await
}

/// Every role signed with one ML-DSA-65 key.
#[tokio::test]
async fn ml_dsa_65_repository() {
    let repo = load("ml-dsa-65").await.unwrap();
    assert_eq!(target(&repo).await, b"post-quantum signed target\n");
}

/// Every role signed with an Ed25519 and an ML-DSA-65 key, threshold 2 (a hybrid set-up).
#[tokio::test]
async fn ml_dsa_hybrid_repository() {
    let repo = load("ml-dsa-hybrid").await.unwrap();
    assert_eq!(target(&repo).await, b"post-quantum signed target\n");
}

/// Same, but the ML-DSA signature of timestamp.json is altered: the valid Ed25519 signature alone must not
/// reach the threshold.
#[tokio::test]
async fn ml_dsa_bad_signature_is_rejected() {
    let err = load("ml-dsa-hybrid-bad-sig").await.err().expect("loaded");
    assert!(
        err.to_string().contains("timestamp"),
        "unexpected error: {}",
        err
    );
}
