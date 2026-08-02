#![allow(clippy::print_stderr, clippy::print_stdout)]

use std::{
    error::Error,
    fs::File,
    io::{Cursor, Read, Write},
    sync::Arc,
};

use akeep_backup_client_sdk::{
    AkeepClient, DownloadEncryptedFileInput, Integrity, MemoryCredentialStore,
    StoredDeviceCredential, UploadEncryptedFileInput,
};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};
use rand::RngCore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let base_url = required("AKEEP_E2E_BASE_URL")?;
    let device_id = required("AKEEP_E2E_DEVICE_ID")?;
    let device_token = Zeroizing::new(required("AKEEP_E2E_DEVICE_TOKEN")?);
    let padding_bytes = std::env::var("AKEEP_E2E_PADDING_BYTES")
        .ok()
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(0);

    let credential = StoredDeviceCredential::new(device_id, device_token.as_str());
    let client = AkeepClient::builder()
        .base_url(base_url)
        .credential_store(Arc::new(MemoryCredentialStore::new(Some(credential))))
        .build()?;

    let directory = tempfile::tempdir()?;
    let archive_path = directory.path().join("backup.tar");
    let encrypted_path = directory.path().join("backup.akp");
    let downloaded_path = directory.path().join("downloaded.akp");
    let decrypted_path = directory.path().join("restored.tar");
    let restore_directory = directory.path().join("restore");
    std::fs::create_dir(&restore_directory)?;

    create_archive(&archive_path, padding_bytes)?;

    let mut key = Zeroizing::new([0_u8; 32]);
    let mut nonce = [0_u8; 12];
    rand::rng().fill_bytes(&mut *key);
    rand::rng().fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key).map_err(|_| "invalid AEAD key")?;
    let plaintext = std::fs::read(&archive_path)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| "archive encryption failed")?;
    let mut encrypted = File::create(&encrypted_path)?;
    encrypted.write_all(&nonce)?;
    encrypted.write_all(&ciphertext)?;
    encrypted.sync_all()?;

    let client_upload_id = format!("backup-client-e2e-{}", Uuid::new_v4());
    let mut upload = UploadEncryptedFileInput::encrypted_archive(
        &encrypted_path,
        client_upload_id.clone(),
        format!("{client_upload_id}.akp"),
    );
    upload.source = "backup-client-e2e".to_owned();
    upload.external_ref = Some(client_upload_id);
    upload.integrity = Some(Integrity {
        algorithm: "chacha20poly1305".to_owned(),
        value: None,
    });

    let object = client.objects().upload_encrypted_file(upload).await?;
    let round_trip = async {
        client
            .objects()
            .download_encrypted_file(DownloadEncryptedFileInput {
                object_id: object.id.clone(),
                destination: downloaded_path.clone(),
                progress: None,
                cancellation: CancellationToken::new(),
            })
            .await?;

        let downloaded = std::fs::read(&downloaded_path)?;
        if downloaded.len() < nonce.len() {
            return Err("downloaded encrypted file was truncated".into());
        }
        let restored = cipher
            .decrypt(
                Nonce::from_slice(&downloaded[..nonce.len()]),
                &downloaded[nonce.len()..],
            )
            .map_err(|_| "archive authentication or decryption failed")?;
        std::fs::write(&decrypted_path, restored)?;
        tar::Archive::new(File::open(&decrypted_path)?).unpack(&restore_directory)?;
        let restored_text = std::fs::read_to_string(restore_directory.join("source.txt"))?;
        if restored_text != "Akeep Backup Client encrypted E2E\n" {
            return Err("restored archive content did not match".into());
        }
        Ok::<(), Box<dyn Error>>(())
    }
    .await;

    let cleanup = client.objects().delete(&object.id).await;
    round_trip?;
    cleanup?;
    println!("Backup Client archive/encrypt/upload/download/decrypt/restore/delete E2E passed.");
    Ok(())
}

fn create_archive(path: &std::path::Path, padding_bytes: u64) -> Result<(), Box<dyn Error>> {
    let file = File::create(path)?;
    let mut archive = tar::Builder::new(file);
    let content = b"Akeep Backup Client encrypted E2E\n";
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o600);
    header.set_cksum();
    archive.append_data(&mut header, "source.txt", Cursor::new(content))?;

    if padding_bytes > 0 {
        let mut padding_header = tar::Header::new_gnu();
        padding_header.set_size(padding_bytes);
        padding_header.set_mode(0o600);
        padding_header.set_cksum();
        archive.append_data(
            &mut padding_header,
            "padding.bin",
            std::io::repeat(0).take(padding_bytes),
        )?;
    }
    archive.finish()?;
    Ok(())
}

fn required(name: &'static str) -> Result<String, Box<dyn Error>> {
    std::env::var(name).map_err(|_| format!("{name} is required").into())
}
