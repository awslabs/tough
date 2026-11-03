use crate::error::{self, Result};
use crate::fetch::{fetch_max_size, fetch_sha256};
use crate::schema::{RoleType, Root, Signed, Target};
use crate::transport::IntoVec;
use crate::{encode_filename, Prefix, Repository, TargetName};
use bytes::Bytes;
use futures::Stream;
use snafu::{ensure, futures::TryStreamExt, ResultExt};
use std::path::Path;
use std::pin::Pin;
use tokio::io::AsyncWriteExt;

impl Repository {
    /// Cache an entire or partial repository to disk, including all required metadata.
    /// The cached repo will be local, using filesystem paths.
    ///
    /// * `metadata_outdir` is the directory where cached metadata files will be saved.
    /// * `targets_outdir` is the directory where cached targets files will be saved.
    /// * `targets_subset` is the list of targets to include in the cached repo. If no subset is
    ///   specified (`None`), then *all* targets are included in the cache.
    /// * `cache_root_chain` specifies whether or not we will cache all versions of `root.json`.
    ///   Versions from the trusted root through the current one are written as they were verified
    ///   during load. Older versions are fetched from the repository and cannot be authenticated
    ///   against the trusted root, so a cached version older than the trusted root must not be
    ///   used as a trust anchor.
    pub async fn cache<P1, P2, S>(
        &self,
        metadata_outdir: P1,
        targets_outdir: P2,
        targets_subset: Option<&[S]>,
        cache_root_chain: bool,
    ) -> Result<()>
    where
        P1: AsRef<Path>,
        P2: AsRef<Path>,
        S: AsRef<str>,
    {
        // Create the output directories if the do not exist.
        tokio::fs::create_dir_all(metadata_outdir.as_ref())
            .await
            .context(error::CacheDirectoryCreateSnafu {
                path: metadata_outdir.as_ref(),
            })?;
        tokio::fs::create_dir_all(targets_outdir.as_ref())
            .await
            .context(error::CacheDirectoryCreateSnafu {
                path: targets_outdir.as_ref(),
            })?;

        // Fetch targets and save them to the outdir
        if let Some(target_list) = targets_subset {
            for raw_name in target_list {
                let target_name = TargetName::new(raw_name.as_ref())?;
                self.cache_target(&targets_outdir, &target_name).await?;
            }
        } else {
            let targets = &self.targets.signed.targets_map();
            for target_name in targets.keys() {
                self.cache_target(&targets_outdir, target_name).await?;
            }
        }

        // Cache all metadata
        self.cache_metadata_impl(&metadata_outdir).await?;

        if cache_root_chain {
            self.cache_root_chain(&metadata_outdir).await?;
        }
        Ok(())
    }

    /// Cache only a repository's metadata files (snapshot, targets, timestamp), including any
    /// delegated targets metadata.  The cached files will be saved to the local filesystem.
    ///
    /// * `metadata_outdir` is the directory where cached metadata files will be saved.
    /// * `cache_root_chain` specifies whether or not we will cache all versions of `root.json`.
    ///   Versions from the trusted root through the current one are written as they were verified
    ///   during load. Older versions are fetched from the repository and cannot be authenticated
    ///   against the trusted root, so a cached version older than the trusted root must not be
    ///   used as a trust anchor.
    pub async fn cache_metadata<P>(&self, metadata_outdir: P, cache_root_chain: bool) -> Result<()>
    where
        P: AsRef<Path>,
    {
        // Create the output directory if it does not exist.
        tokio::fs::create_dir_all(metadata_outdir.as_ref())
            .await
            .context(error::CacheDirectoryCreateSnafu {
                path: metadata_outdir.as_ref(),
            })?;

        self.cache_metadata_impl(&metadata_outdir).await?;

        if cache_root_chain {
            self.cache_root_chain(metadata_outdir).await?;
        }
        Ok(())
    }

    /// Cache repository metadata files, including delegated targets metadata
    async fn cache_metadata_impl<P>(&self, metadata_outdir: P) -> Result<()>
    where
        P: AsRef<Path>,
    {
        write_metadata_file(
            &metadata_outdir,
            &self.snapshot_filename(),
            &self.snapshot_bytes,
        )
        .await?;
        write_metadata_file(
            &metadata_outdir,
            &self.targets_filename(),
            &self.targets_bytes,
        )
        .await?;
        write_metadata_file(&metadata_outdir, "timestamp.json", &self.timestamp_bytes).await?;

        for name in self.targets.signed.role_names() {
            if let Some(filename) = self.delegated_filename(name) {
                if let Some(bytes) = self.delegated_metadata_bytes.get(name) {
                    let outpath = metadata_outdir.as_ref().join(&filename);
                    tokio::fs::write(&outpath, bytes)
                        .await
                        .context(error::CacheFileWriteSnafu { path: outpath })?;
                }
            }
        }

        Ok(())
    }

    /// Cache all versions of root.json less than or equal to the current version.
    ///
    /// Versions from the trusted root through the current one are written as they were verified
    /// during load. Older versions are fetched using `Transport`, and each one must be signed by a
    /// threshold of its own keys and must sign the next newer version. These checks do not
    /// verify older versions against the trusted root; a client that loads the cached repository
    /// verifies them from its own trusted root.
    async fn cache_root_chain<P>(&self, outdir: P) -> Result<()>
    where
        P: AsRef<Path>,
    {
        let mut newer_root: Signed<Root> = serde_json::from_slice(&self.trusted_root_bytes)
            .context(error::ParseTrustedMetadataSnafu)?;
        let trusted_version = newer_root.signed.version.get();

        let mut older_roots = Vec::new();
        for ver in (1..trusted_version).rev() {
            let filename = format!("{ver}.root.json");
            let url =
                self.metadata_base_url
                    .join(&filename)
                    .with_context(|_| error::JoinUrlSnafu {
                        path: filename.clone(),
                        url: self.metadata_base_url.clone(),
                    })?;
            let data = fetch_max_size(
                self.transport.as_ref(),
                url.clone(),
                self.limits.max_root_size,
                "max_root_size argument",
            )
            .await?
            .into_vec()
            .await
            .context(error::TransportSnafu { url })?;
            let root: Signed<Root> =
                serde_json::from_slice(&data).context(error::ParseMetadataSnafu {
                    role: RoleType::Root,
                })?;
            ensure!(
                root.signed.version.get() == ver,
                error::VersionMismatchSnafu {
                    role: RoleType::Root,
                    fetched: root.signed.version,
                    expected: ver,
                }
            );
            root.signed
                .verify_role(&root)
                .context(error::VerifyMetadataSnafu {
                    role: RoleType::Root,
                })?;
            root.signed
                .verify_role(&newer_root)
                .context(error::VerifyMetadataSnafu {
                    role: RoleType::Root,
                })?;
            older_roots.push((filename, data));
            newer_root = root;
        }

        for (ver, data) in self.updated_root_bytes.iter().rev() {
            write_metadata_file(&outdir, &format!("{ver}.root.json"), data).await?;
        }
        write_metadata_file(
            &outdir,
            &format!("{trusted_version}.root.json"),
            &self.trusted_root_bytes,
        )
        .await?;
        for (filename, data) in &older_roots {
            write_metadata_file(&outdir, filename, data).await?;
        }
        Ok(())
    }

    /// Prepends the version number to the snapshot.json filename if using consistent snapshot mode.
    fn snapshot_filename(&self) -> String {
        if self.root.signed.consistent_snapshot {
            format!("{}.snapshot.json", self.snapshot.signed.version)
        } else {
            "snapshot.json".to_owned()
        }
    }

    /// Prepends the version number to the targets.json filename if using consistent snapshot mode.
    fn targets_filename(&self) -> String {
        if self.root.signed.consistent_snapshot {
            format!("{}.targets.json", self.targets.signed.version)
        } else {
            "targets.json".to_owned()
        }
    }

    /// Prepends the version number to the role.json filename if using consistent snapshot mode.
    fn delegated_filename(&self, name: &str) -> Option<String> {
        if self.root.signed.consistent_snapshot {
            Some(format!(
                "{}.{}.json",
                self.snapshot
                    .signed
                    .meta
                    .get(&format!("{name}.json"))?
                    .version,
                encode_filename(name)
            ))
        } else {
            Some(format!("{}.json", encode_filename(name)))
        }
    }

    /// Saves a signed target to the specified `outdir`. Retains the digest-prepended filename if
    /// consistent snapshots are used.
    async fn cache_target<P: AsRef<Path>>(&self, outdir: P, name: &TargetName) -> Result<()> {
        self.save_target(
            name,
            outdir,
            if self.consistent_snapshot {
                Prefix::Digest
            } else {
                Prefix::None
            },
        )
        .await
    }

    /// Prepends the target digest to the name if using consistent snapshots. Returns both the
    /// digest and the filename.
    pub(crate) fn target_digest_and_filename(
        &self,
        target: &Target,
        name: &TargetName,
    ) -> (Vec<u8>, String) {
        let sha256 = &target.hashes.sha256.clone().into_vec();
        if self.consistent_snapshot {
            (
                sha256.clone(),
                format!("{}.{}", hex::encode(sha256), name.resolved()),
            )
        } else {
            (sha256.clone(), name.resolved().to_owned())
        }
    }

    /// Fetches the signed target using `Transport`. Aborts with error if the fetched target is
    /// larger than its signed size.
    pub(crate) async fn fetch_target(
        &self,
        target: &Target,
        digest: &[u8],
        filename: &str,
    ) -> Result<Pin<Box<dyn Stream<Item = Result<Bytes>> + Send + Sync + 'static>>> {
        let url = self
            .targets_base_url
            .join(filename)
            .with_context(|_| error::JoinUrlSnafu {
                path: filename,
                url: self.targets_base_url.clone(),
            })?;

        let base = if self.targets_base_url.as_str().ends_with('/') {
            self.targets_base_url.as_str().to_string()
        } else {
            format!("{}/", self.targets_base_url.as_str())
        };
        ensure!(
            url.as_str().starts_with(&base),
            error::InvalidTargetNameSnafu {
                inner: format!(
                    "target filename '{}' escapes targets base URL '{}'",
                    filename, self.targets_base_url
                ),
            }
        );
        Ok(Box::pin(
            fetch_sha256(
                self.transport.as_ref(),
                url.clone(),
                target.length,
                "targets.json",
                digest,
            )
            .await?
            .context(error::TransportSnafu { url }),
        ))
    }
}

/// Writes `data` to `filename` in `outdir`.
async fn write_metadata_file<P: AsRef<Path>>(outdir: P, filename: &str, data: &[u8]) -> Result<()> {
    let outdir_canonical =
        tokio::fs::canonicalize(outdir.as_ref())
            .await
            .context(error::AbsolutePathSnafu {
                path: outdir.as_ref(),
            })?;
    let outpath = outdir_canonical.join(filename);
    ensure!(
        outpath.starts_with(&outdir_canonical),
        error::InvalidTargetNameSnafu {
            inner: format!("metadata filename '{filename}' escapes output directory"),
        }
    );
    let mut file = tokio::fs::File::create(&outpath)
        .await
        .context(error::CacheFileWriteSnafu { path: &outpath })?;
    file.write_all(data)
        .await
        .context(error::CacheFileWriteSnafu {
            path: outpath.clone(),
        })?;
    file.flush()
        .await
        .context(error::CacheFileWriteSnafu { path: outpath })
}
