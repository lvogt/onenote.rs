//! Files in the file data store of password-protected sections, such as images
//! and attachments.
//!
//! The file data is encrypted as one AES-CBC chain. The IV is derived from the
//! `keyData` salt like the IV of the first segment of an agile
//! `EncryptedPackage` (see \[MS-OFFCRYPTO\] 2.3.4.15), but unlike there, the
//! data is not split into segments. The plaintext is the `u64` size of the
//! file, the file and padding.

use super::object_key::{AES_BLOCK_SIZE, ObjectKey};
use crate::errors::Result;
use crate::fs::FileSource;
use crate::onestore::shared::file_blob::FileBlob;
use bytes::Bytes;
use std::io;
use std::sync::Arc;

const BLOCK_SIZE: u64 = AES_BLOCK_SIZE as u64;

/// The size of the file size in front of the file.
const SIZE_LEN: u64 = 8;

/// Returns a blob that decrypts the file in `encrypted` while it is read.
///
/// Only the size of the file is decrypted here. A file can be referenced many
/// times, so the references must not hold a decrypted copy each.
pub(crate) fn decrypt_file_data(key: &ObjectKey, encrypted: &FileBlob) -> Result<FileBlob> {
    let encrypted_size = encrypted.size();
    if encrypted_size % BLOCK_SIZE != 0 {
        return Err(onestore_parse_error!(
            "Encrypted file data of {} bytes is not a multiple of the AES block size",
            encrypted_size
        )
        .into());
    }
    if encrypted_size == 0 {
        return Err(onestore_parse_error!("Encrypted file data is too short").into());
    }

    let source = DecryptedSource {
        encrypted: encrypted.clone(),
        key: key.clone(),
    };
    let size = source
        .read_at(0, SIZE_LEN as usize)?
        .as_ref()
        .try_into()
        .map(u64::from_le_bytes)
        .map_err(|_| onestore_parse_error!("Encrypted file data is too short"))?;
    if size > encrypted_size.saturating_sub(SIZE_LEN) {
        return Err(onestore_parse_error!(
            "Encrypted file data of {} bytes declares a size of {} bytes",
            encrypted_size,
            size
        )
        .into());
    }

    Ok(FileBlob::from_source(Arc::new(source), SIZE_LEN, size))
}

/// The plaintext of encrypted file data.
///
/// In CBC mode, a block can be decrypted with just the ciphertext block before
/// it, so reads only decrypt the blocks they need.
struct DecryptedSource {
    /// A multiple of [`BLOCK_SIZE`] long.
    encrypted: FileBlob,
    key: ObjectKey,
}

impl FileSource for DecryptedSource {
    fn byte_length(&self) -> u64 {
        self.encrypted.size()
    }

    fn read_at(&self, offset: u64, len: usize) -> io::Result<Bytes> {
        let out_of_bounds = || {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "read of encrypted file data out of bounds: offset={offset} len={len} \
                     byte_length={}",
                    self.byte_length()
                ),
            )
        };
        let end = offset
            .checked_add(len as u64)
            .filter(|&end| end <= self.byte_length())
            .ok_or_else(out_of_bounds)?;
        if len == 0 {
            return Ok(Bytes::new());
        }

        // The end of the data is a block boundary, so this stays in bounds.
        let blocks_end = end.next_multiple_of(BLOCK_SIZE);
        let blocks_start = offset.saturating_sub(offset % BLOCK_SIZE);
        // The block before the first one, if there is one.
        let read_start = blocks_start.saturating_sub(BLOCK_SIZE);

        let ciphertext = self.encrypted.read_range(read_start, blocks_end)?;
        let (previous, blocks) = if blocks_start == 0 {
            (None, &ciphertext[..])
        } else {
            let (previous, blocks) = ciphertext
                .split_at_checked(AES_BLOCK_SIZE)
                .ok_or_else(out_of_bounds)?;
            (Some(previous), blocks)
        };
        let plaintext = self
            .key
            .decrypt_file_blocks(previous, blocks)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

        // Less than `BLOCK_SIZE`, so the cast is lossless.
        let start = (offset % BLOCK_SIZE) as usize;
        start
            .checked_add(len)
            .filter(|&end| end <= plaintext.len())
            .map(|end| Bytes::from(plaintext).slice(start..end))
            .ok_or_else(out_of_bounds)
    }
}

#[cfg(test)]
mod tests {
    use super::{DecryptedSource, decrypt_file_data};
    use crate::errors::Result;
    use crate::fs::FileSource;
    use crate::onestore::desktop::encryption::test_data;
    use crate::onestore::shared::file_blob::FileBlob;
    use bytes::Bytes;
    use std::io::Read;

    fn decrypt(data: &[u8]) -> Result<FileBlob> {
        let encrypted = FileBlob::from_bytes(Bytes::copy_from_slice(data));
        decrypt_file_data(&test_data::object_key(), &encrypted)
    }

    fn read(blob: &FileBlob) -> Vec<u8> {
        let mut data = Vec::new();
        blob.read().read_to_end(&mut data).unwrap();
        data
    }

    #[test]
    fn decrypts_file_data() {
        let data = [
            0xb7, 0xac, 0xfe, 0x51, 0xf9, 0x4b, 0x37, 0x18, // ciphertext
            0x47, 0x6e, 0xc3, 0xd6, 0x2d, 0x4e, 0x83, 0xcc, //
            0xa4, 0xd7, 0x28, 0xd6, 0x20, 0x46, 0xb9, 0x2d, //
            0x4f, 0x0b, 0x4b, 0x7f, 0x6e, 0x15, 0x4e, 0x6b, //
        ];

        let file = decrypt(&data).unwrap();

        assert_eq!(file.size(), 17);
        assert_eq!(read(&file), b"Sample attachment");
    }

    #[test]
    fn decrypts_every_range_of_file_data() {
        let plaintext: Vec<u8> = (0..64).collect();
        let source = DecryptedSource {
            encrypted: FileBlob::from_bytes(test_data::encrypt_file_data(&plaintext).into()),
            key: test_data::object_key(),
        };

        for start in 0..=plaintext.len() {
            for end in start..=plaintext.len() {
                let data = source.read_at(start as u64, end - start).unwrap();

                assert_eq!(data, plaintext[start..end], "{start}..{end}");
            }
        }
    }

    #[test]
    fn rejects_reads_past_the_end() {
        let source = DecryptedSource {
            encrypted: FileBlob::from_bytes(test_data::encrypt_file_data(&[0; 32]).into()),
            key: test_data::object_key(),
        };

        for (offset, len) in [(0, 33), (32, 1), (u64::MAX, 1)] {
            let err = source.read_at(offset, len).unwrap_err();

            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn decrypts_empty_file_data() {
        let data = test_data::encrypt_file_data(&[
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // size
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // padding
        ]);

        let file = decrypt(&data).unwrap();

        assert_eq!(file.size(), 0);
        assert!(read(&file).is_empty());
    }

    #[test]
    fn rejects_file_data_size_larger_than_the_data() {
        let data = test_data::encrypt_file_data(&[
            0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // size
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // data
        ]);

        let err = decrypt(&data).unwrap_err();

        assert!(err.to_string().contains("declares a size of 9 bytes"));
    }

    #[test]
    fn rejects_file_data_that_is_not_block_aligned() {
        let err = decrypt(&[0; 17]).unwrap_err();

        assert!(
            err.to_string()
                .contains("not a multiple of the AES block size")
        );
    }

    #[test]
    fn rejects_file_data_without_size() {
        let err = decrypt(&[]).unwrap_err();

        assert!(err.to_string().contains("too short"));
    }
}
