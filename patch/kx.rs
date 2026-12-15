//! Wymiana kluczy na porcie sygnalizacyjnym hbbs (TCP 21116).
//!
//! Klient RustDesk zalogowany do serwera API szyfruje połączenie z hbbs i czeka
//! na klucz podpisany przez serwer. hbbs w wersji OSS go nie wysyła, więc klient
//! kończy z "Failed to secure tcp: deadline has elapsed". Ten moduł dokłada
//! brakującą połowę. Klient niezalogowany pomija ofertę i rozmawia jak dotąd.
//!
//! Wersje wymiany: klient 1.5+ dostaje osobny klucz na każdy kierunek (wersja 1),
//! starszy jeden wspólny (wersja 0). hbb_common z oficjalnego serwera nie zna
//! jeszcze wersji 1, dlatego jej pola i wyprowadzanie kluczy są tutaj. Schemat
//! jest taki jak w hbb_common klienta 1.5 (src/tcp.rs, KX_*).
//!
//! Plik jest dokładany do oficjalnego kodu przez patch/apply.py. `KxSink::send`
//! i `KxStream::next` mają ten sam kształt co oryginalne typy, dzięki czemu
//! reszta serwera pozostaje nietknięta.

use hbb_common::{
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, SplitStream, StreamExt},
    },
    log,
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message::Union, KeyExchange, RendezvousMessage},
    tcp::Encrypt,
    tokio::net::TcpStream,
    tokio_util::codec::Framed,
};
use sodiumoxide::crypto::{box_, generichash, secretbox, sign};
use std::{
    io::{Error, ErrorKind},
    sync::{Arc, Mutex},
};

type Tcp = Framed<TcpStream, BytesCodec>;
/// Ustawiany przez stronę czytającą po wymianie, używany przez piszącą.
type SharedCipher = Arc<Mutex<Option<Encrypt>>>;

const VERSION: u32 = 1;
const PARAMS_DOMAIN: &[u8] = b"rdkx-params";
const SPLIT_CONTEXT: &[u8] = b"rdkx-spl";
const SPLIT_INITIATOR: u8 = 1; // klient -> serwer
const SPLIT_RESPONDER: u8 = 2; // serwer -> klient

/// Nasza połowa wymiany, trzymana do odpowiedzi klienta.
struct Offer {
    sk: box_::SecretKey,
    /// Klucz publiczny tak, jak został podpisany: z ustawionym bitem 255.
    pk: [u8; box_::PUBLICKEYBYTES],
}

impl Offer {
    fn new(server_sk: &sign::SecretKey) -> (KeyExchange, Self) {
        let (pk, sk) = box_::gen_keypair();
        let mut pk = pk.0;
        // X25519 pomija ten bit, więc stary klient go nie zauważy. Klient 1.5
        // wymaga wtedy podpisanych parametrów i nie da się po drodze obniżyć
        // wersji.
        pk[box_::PUBLICKEYBYTES - 1] |= 0x80;
        // KxParams { bytes pk = 1; uint32 version = 2; }
        let mut params = PARAMS_DOMAIN.to_vec();
        params.extend([0x0a, pk.len() as u8]);
        params.extend(pk);
        params.extend([0x10, VERSION as u8]);
        let mut ex = KeyExchange {
            keys: vec![sign::sign(&pk, server_sk).into()],
            ..Default::default()
        };
        let extra = ex.special_fields.mut_unknown_fields();
        extra.add_varint(2, VERSION as u64);
        extra.add_length_delimited(3, sign::sign(&params, server_sk));
        (ex, Self { sk, pk })
    }

    /// Szyfry (odbiór, nadawanie) dla wersji wybranej przez klienta.
    fn accept(&self, reply: &KeyExchange) -> Result<(Encrypt, Encrypt), String> {
        let [client_pk, sealed] = reply.keys.as_slice() else {
            return Err(format!("expected 2 keys, got {}", reply.keys.len()));
        };
        let key = Encrypt::decode(sealed, client_pk, &self.sk).map_err(|e| e.to_string())?;
        match picked_version(reply)? {
            0 => Ok((Encrypt::new(key.clone()), Encrypt::new(key))),
            v if v == VERSION as u64 => Ok((
                Encrypt::new(subkey(&key, SPLIT_INITIATOR, client_pk, &self.pk)?),
                Encrypt::new(subkey(&key, SPLIT_RESPONDER, client_pk, &self.pk)?),
            )),
            other => Err(format!("unsupported version {}", other)),
        }
    }
}

/// Pole `version` (nr 2). Czytane z bajtów, żeby działało tak samo z definicją
/// KeyExchange, która je zna, i z tą, która go jeszcze nie zna.
fn picked_version(reply: &KeyExchange) -> Result<u64, String> {
    let bytes = reply.write_to_bytes().map_err(|e| e.to_string())?;
    let mut rest = bytes.as_slice();
    let mut version = 0;
    while !rest.is_empty() {
        let tag = varint(&mut rest)?;
        match tag & 7 {
            0 => {
                let value = varint(&mut rest)?;
                if tag >> 3 == 2 {
                    version = value;
                }
            }
            2 => {
                let len = varint(&mut rest)? as usize;
                rest = rest.get(len..).ok_or("truncated message")?;
            }
            _ => return Err("unexpected field type".to_owned()),
        }
    }
    Ok(version)
}

fn varint(rest: &mut &[u8]) -> Result<u64, String> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (byte, tail) = rest.split_first().ok_or("truncated message")?;
        *rest = tail;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err("bad varint".to_owned())
}

fn subkey(
    key: &secretbox::Key,
    direction: u8,
    client_pk: &[u8],
    server_pk: &[u8],
) -> Result<secretbox::Key, String> {
    let failed = |_| "key derivation failed".to_owned();
    let mut h =
        generichash::State::new(Some(secretbox::KEYBYTES), Some(&key.0)).map_err(failed)?;
    let version = VERSION.to_le_bytes();
    // Kolejno: kontekst, kierunek, wersja oferowana, wersja wybrana, klucze.
    for part in [SPLIT_CONTEXT, &[direction], &version, &version, client_pk, server_pk] {
        h.update(part).map_err(failed)?;
    }
    let mut out = [0u8; secretbox::KEYBYTES];
    out.copy_from_slice(h.finalize().map_err(failed)?.as_ref());
    Ok(secretbox::Key(out))
}

pub struct KxSink {
    inner: SplitSink<Tcp, Bytes>,
    cipher: SharedCipher,
}

pub struct KxStream {
    inner: SplitStream<Tcp>,
    /// None, gdy oferty nie było albo została już przyjęta.
    offer: Option<Offer>,
    decrypt: Option<Encrypt>,
    cipher: SharedCipher,
}

/// Opakowuje połączenie i, jeśli serwer ma klucz prywatny, wysyła ofertę.
pub async fn secure(
    inner: SplitSink<Tcp, Bytes>,
    stream: SplitStream<Tcp>,
    server_sk: Option<&sign::SecretKey>,
) -> (KxSink, KxStream) {
    let cipher = SharedCipher::default();
    let mut sink = KxSink {
        inner,
        cipher: cipher.clone(),
    };
    let mut offer = None;
    if let Some(server_sk) = server_sk {
        let (ex, ours) = Offer::new(server_sk);
        let mut msg = RendezvousMessage::new();
        msg.set_key_exchange(ex);
        match msg.write_to_bytes() {
            Ok(bytes) => match sink.send(Bytes::from(bytes)).await {
                Ok(()) => offer = Some(ours),
                Err(err) => log::debug!("Key exchange offer not sent: {}", err),
            },
            Err(err) => log::error!("Key exchange offer: {}", err),
        }
    }
    (
        sink,
        KxStream {
            inner: stream,
            offer,
            decrypt: None,
            cipher,
        },
    )
}

impl KxSink {
    pub async fn send(&mut self, bytes: Bytes) -> Result<(), Error> {
        let bytes = match self.cipher.lock().unwrap().as_mut() {
            Some(cipher) => Bytes::from(cipher.enc(&bytes)),
            None => bytes,
        };
        self.inner.send(bytes).await
    }
}

impl KxStream {
    pub async fn next(&mut self) -> Option<Result<BytesMut, Error>> {
        loop {
            let mut bytes = match self.inner.next().await? {
                Ok(bytes) => bytes,
                Err(err) => return Some(Err(err)),
            };
            if let Some(decrypt) = self.decrypt.as_mut() {
                return Some(decrypt.dec(&mut bytes).map(|_| bytes));
            }
            let Some(offer) = self.offer.as_ref() else {
                return Some(Ok(bytes));
            };
            let reply = match RendezvousMessage::parse_from_bytes(&bytes).map(|m| m.union) {
                Ok(Some(Union::KeyExchange(reply))) => reply,
                _ => return Some(Ok(bytes)),
            };
            // Zła odpowiedź kończy połączenie. Powrót do czystego tekstu
            // pozwoliłby komuś po drodze wyłączyć szyfrowanie.
            match offer.accept(&reply) {
                Ok((decrypt, encrypt)) => {
                    self.decrypt = Some(decrypt);
                    *self.cipher.lock().unwrap() = Some(encrypt);
                    self.offer = None;
                }
                Err(err) => {
                    let msg = format!("key exchange: {}", err);
                    return Some(Err(Error::new(ErrorKind::InvalidData, msg)));
                }
            }
        }
    }
}
