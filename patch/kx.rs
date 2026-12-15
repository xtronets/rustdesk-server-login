//! Wymiana kluczy na porcie sygnalizacyjnym hbbs (TCP 21116).
//!
//! Klient RustDesk zalogowany do serwera API szyfruje połączenie z hbbs i czeka
//! na klucz podpisany przez serwer. hbbs w wersji OSS go nie wysyła, więc klient
//! kończy z "Failed to secure tcp: deadline has elapsed". Ten moduł dokłada
//! brakującą połowę. Klient niezalogowany pomija ofertę i rozmawia jak dotąd.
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
use sodiumoxide::crypto::{box_, sign};
use std::{
    io::{Error, ErrorKind},
    sync::{Arc, Mutex},
};

type Tcp = Framed<TcpStream, BytesCodec>;
/// Ustawiany przez stronę czytającą po wymianie, używany przez piszącą.
type SharedCipher = Arc<Mutex<Option<Encrypt>>>;

pub struct KxSink {
    inner: SplitSink<Tcp, Bytes>,
    cipher: SharedCipher,
}

pub struct KxStream {
    inner: SplitStream<Tcp>,
    /// Klucz tej oferty; None, gdy jej nie było albo została już przyjęta.
    offer: Option<box_::SecretKey>,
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
        let (pk, sk) = box_::gen_keypair();
        let mut msg = RendezvousMessage::new();
        msg.set_key_exchange(KeyExchange {
            keys: vec![sign::sign(&pk.0, server_sk).into()],
            ..Default::default()
        });
        match msg.write_to_bytes() {
            Ok(bytes) => match sink.send(Bytes::from(bytes)).await {
                Ok(()) => offer = Some(sk),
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
            let Some(sk) = self.offer.as_ref() else {
                return Some(Ok(bytes));
            };
            let reply = match RendezvousMessage::parse_from_bytes(&bytes).map(|m| m.union) {
                Ok(Some(Union::KeyExchange(reply))) => reply,
                _ => return Some(Ok(bytes)),
            };
            // Zła odpowiedź kończy połączenie. Powrót do czystego tekstu
            // pozwoliłby komuś po drodze wyłączyć szyfrowanie.
            let key = match reply.keys.as_slice() {
                [pk, sealed] => Encrypt::decode(sealed, pk, sk),
                keys => {
                    let msg = format!("key exchange: expected 2 keys, got {}", keys.len());
                    return Some(Err(Error::new(ErrorKind::InvalidData, msg)));
                }
            };
            match key {
                Ok(key) => {
                    self.decrypt = Some(Encrypt::new(key.clone()));
                    *self.cipher.lock().unwrap() = Some(Encrypt::new(key));
                    self.offer = None;
                }
                Err(err) => {
                    return Some(Err(Error::new(ErrorKind::InvalidData, err.to_string())));
                }
            }
        }
    }
}
