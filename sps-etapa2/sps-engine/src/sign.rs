//! Firma y verificación OpenPGP separadas (`<paquete>.sps.sig`), sin depender del binario `gpg`.
//! La verificación se hace en streaming sobre el archivo, y solo con claves del anillo de confianza.
use crate::{bail, error::Result};
use pgp::{
    composed::{ArmorOptions, Deserializable, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder},
    crypto::hash::HashAlgorithm,
    types::{KeyDetails, Password},
};
use std::{fs, io::Read, path::Path};

fn parse<T: Deserializable>(bytes: &[u8]) -> Result<T> {
    if bytes.starts_with(b"-----BEGIN") {
        let (v, _) = T::from_armor_single(bytes)?;
        Ok(v)
    } else {
        Ok(T::from_bytes(bytes)?)
    }
}

pub fn load_secret(path: &Path) -> Result<SignedSecretKey> {
    parse(&fs::read(path)?)
}

/// Crea una clave de firma Ed25519 nueva (solo para desarrollo y pruebas). Devuelve (secreta, pública) en armadura ASCII.
pub fn keygen(uid: &str, passphrase: Option<&str>) -> Result<(String, String, String)> {
    // Misma disposición que una clave GPG típica: primaria solo para certificar [C] y subclave de firma [S].
    let sub = SubkeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .can_authenticate(false)
        .passphrase(passphrase.map(|s| s.to_string()))
        .build()
        .map_err(|e| crate::error::Error(format!("parámetros de subclave: {e}")))?;
    let params = SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(false)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(uid.into())
        .passphrase(passphrase.map(|s| s.to_string()))
        .subkeys(vec![sub])
        .build()
        .map_err(|e| crate::error::Error(format!("parámetros de clave: {e}")))?;
    let sk = params.generate(rand::thread_rng())?;
    let signed = sk;
    let public = SignedPublicKey::from(signed.clone());
    Ok((
        signed.to_armored_string(ArmorOptions::default())?,
        public.to_armored_string(ArmorOptions::default())?,
        format!("{}", signed.fingerprint()),
    ))
}

/// Firma `archive` y escribe `<archive>.sig` (armadura ASCII). Devuelve la huella del firmante.
pub fn sign_file(archive: &Path, key: &Path, passphrase: Option<&str>) -> Result<(std::path::PathBuf, String)> {
    let sk = load_secret(key)?;
    let pw = passphrase.map(Password::from).unwrap_or_else(Password::empty);
    let f = fs::File::open(archive)?;
    let rd = std::io::BufReader::new(f);
    // Preferir una subclave con la bandera de firma (lo habitual en claves GPG); si no, la primaria.
    let sig = match sk.secret_subkeys.iter().find(|s| s.signatures.iter().any(|g| g.key_flags().sign())) {
        Some(sub) => DetachedSignature::sign_binary_data(rand::thread_rng(), &sub.key, &pw, HashAlgorithm::Sha256, rd)?,
        None => DetachedSignature::sign_binary_data(rand::thread_rng(), &sk.primary_key, &pw, HashAlgorithm::Sha256, rd)?,
    };
    let mut out = archive.as_os_str().to_owned();
    out.push(".sig");
    let out = std::path::PathBuf::from(out);
    fs::write(&out, sig.to_armored_string(ArmorOptions::default())?)?;
    Ok((out, format!("{}", sk.fingerprint())))
}

/// Anillo de confianza: todas las claves públicas de un directorio (*.asc, *.pub, *.gpg, *.pgp).
pub struct Keyring(Vec<SignedPublicKey>);

impl Keyring {
    pub fn load(dir: &Path) -> Result<Keyring> {
        let mut keys = Vec::new();
        let rd = match fs::read_dir(dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Keyring(keys)),
            Err(e) => return Err(e.into()),
        };
        let mut paths: Vec<_> = rd.collect::<std::io::Result<Vec<_>>>()?.into_iter().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !["asc", "pub", "gpg", "pgp"].contains(&ext) {
                continue;
            }
            let k: SignedPublicKey = parse(&fs::read(&p)?).map_err(|e| crate::error::Error(format!("clave {}: {e}", p.display())))?;
            keys.push(k);
        }
        Ok(Keyring(keys))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Verifica `<archive>.sig` contra el anillo. Devuelve la huella de la clave que firmó.
    /// Limitación conocida: aún no se comprueban caducidad ni revocación de claves.
    pub fn verify_file(&self, archive: &Path, sig_path: &Path) -> Result<String> {
        if self.0.is_empty() {
            bail!("no hay claves de confianza configuradas; no se puede verificar la firma");
        }
        let sig_bytes = match fs::read(sig_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("el paquete no tiene firma ({})", sig_path.display()),
            Err(e) => return Err(e.into()),
        };
        let det: DetachedSignature = parse(&sig_bytes).map_err(|e| crate::error::Error(format!("firma ilegible: {e}")))?;
        for k in &self.0 {
            let open = || -> Result<std::io::BufReader<fs::File>> { Ok(std::io::BufReader::new(fs::File::open(archive)?)) };
            if det.signature.verify(k, open()?).is_ok() {
                return Ok(format!("{}", k.fingerprint()));
            }
            for sub in &k.public_subkeys {
                if det.signature.verify(sub, open()?).is_ok() {
                    return Ok(format!("{}", k.fingerprint()));
                }
            }
        }
        bail!("la firma NO es válida para ninguna clave de confianza");
    }
}

#[allow(dead_code)]
fn _assert_read<T: Read>() {}
