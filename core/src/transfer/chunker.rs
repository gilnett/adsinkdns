use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::crypto::hash_blake3;
use crate::error::Result;

pub const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkMetadata {
    pub index: u32,
    pub offset: u64,
    pub size: usize,
    pub blake3_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifest {
    pub file_name: String,
    pub total_size: u64,
    pub chunk_size: usize,
    pub chunk_count: u32,
    pub root_hash: [u8; 32],
    pub chunks: Vec<ChunkMetadata>,
}

impl TransferManifest {
    pub fn build_from_path(path: &Path) -> Result<Self> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("transfer.bin")
            .to_string();
        let file = File::open(path)?;
        Self::build_from_reader(file_name, BufReader::new(file))
    }

    pub fn build_from_reader<R: Read>(file_name: String, mut reader: R) -> Result<Self> {
        let mut chunks = Vec::new();
        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut total_size = 0u64;
        let mut index = 0u32;
        let mut root_hasher = blake3::Hasher::new();

        loop {
            let mut read_bytes = 0;
            while read_bytes < CHUNK_SIZE {
                let n = reader.read(&mut buffer[read_bytes..])?;
                if n == 0 {
                    break;
                }
                read_bytes += n;
            }

            if read_bytes == 0 {
                break;
            }

            let chunk_slice = &buffer[..read_bytes];
            let chunk_hash = hash_blake3(chunk_slice);
            root_hasher.update(&chunk_hash);

            chunks.push(ChunkMetadata {
                index,
                offset: total_size,
                size: read_bytes,
                blake3_hash: chunk_hash,
            });

            total_size += read_bytes as u64;
            index += 1;

            if read_bytes < CHUNK_SIZE {
                break;
            }
        }

        let root_hash = *root_hasher.finalize().as_bytes();

        Ok(Self {
            file_name,
            total_size,
            chunk_size: CHUNK_SIZE,
            chunk_count: index,
            root_hash,
            chunks,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumableTransferState {
    pub total_chunks: u32,
    received_mask: Vec<bool>,
}

impl ResumableTransferState {
    pub fn new(total_chunks: u32) -> Self {
        Self {
            total_chunks,
            received_mask: vec![false; total_chunks as usize],
        }
    }

    pub fn mark_received(&mut self, chunk_index: u32) {
        if let Some(slot) = self.received_mask.get_mut(chunk_index as usize) {
            *slot = true;
        }
    }

    pub fn is_chunk_received(&self, chunk_index: u32) -> bool {
        self.received_mask
            .get(chunk_index as usize)
            .copied()
            .unwrap_or(false)
    }

    pub fn is_complete(&self) -> bool {
        self.received_mask.iter().all(|&received| received)
    }

    pub fn missing_chunks(&self) -> Vec<u32> {
        self.received_mask
            .iter()
            .enumerate()
            .filter_map(|(idx, &received)| if !received { Some(idx as u32) } else { None })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_chunker_manifest_and_resumable_state() {
        let dummy_data = vec![0x42u8; (CHUNK_SIZE * 2) + 500]; // 2 full chunks + 1 partial chunk
        let manifest =
            TransferManifest::build_from_reader("archive.iso".into(), Cursor::new(&dummy_data))
                .expect("invariant: manifest generation succeeds");

        assert_eq!(manifest.chunk_count, 3);
        assert_eq!(manifest.total_size, dummy_data.len() as u64);
        assert_eq!(manifest.chunks[0].size, CHUNK_SIZE);
        assert_eq!(manifest.chunks[1].size, CHUNK_SIZE);
        assert_eq!(manifest.chunks[2].size, 500);

        let mut state = ResumableTransferState::new(manifest.chunk_count);
        assert!(!state.is_complete());
        assert_eq!(state.missing_chunks(), vec![0, 1, 2]);

        state.mark_received(0);
        state.mark_received(2);
        assert_eq!(state.missing_chunks(), vec![1]);
        assert!(!state.is_complete());

        state.mark_received(1);
        assert!(state.is_complete());
        assert!(state.missing_chunks().is_empty());
    }
}
