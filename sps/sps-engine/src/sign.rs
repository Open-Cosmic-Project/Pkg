//! Firma y verificación OpenPGP separadas (`<paquete>.sps.sig`), sin depender del binario `gpg`.
//! La verificación se hace en streaming sobre el archivo, y solo con claves del anillo de confianza.
//! Una clave caducada o revocada NO sirve para verificar (ni la primaria ni la subclave que firmó).
use crate::{bail, error::Result};
use pgp::{
    composed::{ArmorOptions, Deserializable, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder},
    crypto::hash::HashAlgorithm,
    packet::{Signature, SignatureType},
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

/// Segundos desde la época según el reloj del sistema.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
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

/// Huella en el formato canónico del índice: hexadecimal en MAYÚSCULAS, sin separadores.
pub fn fpr_of(k: &impl KeyDetails) -> String {
    format!("{:X}", k.fingerprint())
}

/// Caducidad según la firma de enlace más reciente (la última manda, incluso si quita la caducidad).
fn expiry_of<'a>(created_at: u32, sigs: impl Iterator<Item = &'a Signature>) -> Option<u64> {
    let newest = sigs
        .filter(|s| !matches!(s.typ(), Some(SignatureType::CertRevocation | SignatureType::KeyRevocation | SignatureType::SubkeyRevocation)))
        .filter_map(|s| s.created().map(|c| (c.as_secs(), s)))
        .max_by_key(|(c, _)| *c)?;
    match newest.1.key_expiration_time().map(|d| d.as_secs()) {
        Some(d) if d > 0 => Some(created_at as u64 + d as u64),
        _ => None,
    }
}

/// Motivo por el que la clave primaria no es utilizable en `now`, o None si lo es.
fn primary_problem(k: &SignedPublicKey, now: u64) -> Option<String> {
    if k.verify_bindings().is_err() {
        return Some("las autofirmas de la clave no son válidas".into());
    }
    if !k.details.revocation_signatures.is_empty() {
        return Some("la clave está revocada".into());
    }
    let sigs = k.details.users.iter().flat_map(|u| u.signatures.iter()).chain(k.details.direct_signatures.iter());
    if let Some(exp) = expiry_of(k.primary_key.created_at().as_secs(), sigs) {
        if exp <= now {
            return Some("la clave caducó".into());
        }
    }
    None
}

/// Igual que `primary_problem`, para la subclave que hizo la firma.
fn subkey_problem(sub: &pgp::composed::SignedPublicSubKey, now: u64) -> Option<String> {
    if sub.signatures.iter().any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)) {
        return Some("la subclave de firma está revocada".into());
    }
    if let Some(exp) = expiry_of(sub.key.created_at().as_secs(), sub.signatures.iter()) {
        if exp <= now {
            return Some("la subclave de firma caducó".into());
        }
    }
    None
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
    /// Rechaza claves caducadas o revocadas (con el reloj del sistema).
    pub fn verify_file(&self, archive: &Path, sig_path: &Path) -> Result<String> {
        self.verify_file_as(archive, sig_path, None, now_unix())
    }

    /// Como `verify_file`, pero con `now` explícito y, si `expected` es Some, exigiendo que firme
    /// EXACTAMENTE esa huella primaria (la que declara el índice firmado). `expected` en cualquier capitalización.
    pub fn verify_file_as(&self, archive: &Path, sig_path: &Path, expected: Option<&str>, now: u64) -> Result<String> {
        let sig_bytes = match fs::read(sig_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("el paquete no tiene firma ({})", sig_path.display()),
            Err(e) => return Err(e.into()),
        };
        let open = || -> Result<std::io::BufReader<fs::File>> { Ok(std::io::BufReader::new(fs::File::open(archive)?)) };
        self.verify_with(open, &sig_bytes, expected, now)
    }

    /// Verifica datos que ya están en memoria (p. ej. index.json): se firma, se parsea y se guarda EL MISMO buffer,
    /// sin releer el archivo (no hay ventana entre "verificar" y "usar").
    pub fn verify_bytes_as(&self, data: &[u8], sig_bytes: &[u8], expected: Option<&str>, now: u64) -> Result<String> {
        let open = || -> Result<std::io::Cursor<&[u8]>> { Ok(std::io::Cursor::new(data)) };
        self.verify_with(open, sig_bytes, expected, now)
    }

    fn verify_with<R: Read>(&self, open: impl Fn() -> Result<R>, sig_bytes: &[u8], expected: Option<&str>, now: u64) -> Result<String> {
        if self.0.is_empty() {
            bail!("no hay claves de confianza configuradas; no se puede verificar la firma");
        }
        let det: DetachedSignature = parse(sig_bytes).map_err(|e| crate::error::Error(format!("firma ilegible: {e}")))?;
        if let (Some(c), Some(d)) = (det.signature.created(), det.signature.signature_expiration_time()) {
            if d.as_secs() > 0 && c.as_secs() as u64 + d.as_secs() as u64 <= now {
                bail!("la firma caducó");
            }
        }
        let want = expected.map(|e| e.to_ascii_uppercase());
        let mut reason: Option<String> = None;
        let mut found_expected = want.is_none();
        for k in &self.0 {
            let fp = fpr_of(k);
            if let Some(w) = &want {
                if &fp != w {
                    continue;
                }
                found_expected = true;
            }
            if det.signature.verify(k, open()?).is_ok() {
                match primary_problem(k, now) {
                    None => return Ok(fp),
                    Some(r) => reason = Some(r),
                }
                continue;
            }
            for sub in &k.public_subkeys {
                if det.signature.verify(&sub.key, open()?).is_ok() {
                    match primary_problem(k, now).or_else(|| subkey_problem(sub, now)) {
                        None => return Ok(fp),
                        Some(r) => reason = Some(r),
                    }
                }
            }
        }
        if let Some(r) = reason {
            bail!("firma correcta pero la clave no es utilizable: {r}");
        }
        if !found_expected {
            bail!("la clave {} no está en el anillo de confianza", expected.unwrap_or(""));
        }
        bail!("la firma NO es válida para ninguna clave de confianza");
    }
}

#[allow(dead_code)]
fn _assert_read<T: Read>() {}
