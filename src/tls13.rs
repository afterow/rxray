use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};

pub(crate) const MAX_PLAIN: usize = 1 << 14;

pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk[..32]);
    out
}

pub(crate) fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full = format!("tls13 {}", label);
    let mut info = Vec::with_capacity(full.len() + context.len() + 4);
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha256>::new(None, secret);
    let mut out = vec![0u8; len];
    hk.expand(&info, &mut out).expect("hkdf expand");
    out
}

pub fn transcript_hash(data: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().to_vec()
}

pub(crate) struct TrafficKeys {
    cipher: Aes128Gcm,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    pub(crate) fn from_secret(secret: &[u8]) -> Self {
        let key = expand_label(secret, "key", &[], 16);
        let iv_v = expand_label(secret, "iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_v);
        Self {
            cipher: Aes128Gcm::new(GenericArray::from_slice(&key)),
            iv,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for i in 0..8 {
            n[4 + i] ^= ((self.seq >> (8 * (7 - i))) & 0xff) as u8;
        }
        n
    }

    pub(crate) fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = self.nonce();
        self.seq += 1;
        self.cipher
            .encrypt(GenericArray::from_slice(&nonce), plain)
            .expect("tls encrypt")
    }

    pub(crate) fn decrypt(&mut self, cipher_text: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.nonce();
        self.seq += 1;
        self.cipher
            .decrypt(GenericArray::from_slice(&nonce), cipher_text)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: record decrypt failed"))
    }
}

pub(crate) async fn read_raw_record<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_PLAIN + 512 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: record too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

pub(crate) async fn read_record<R: AsyncRead + Unpin>(r: &mut R, keys: &mut TrafficKeys) -> io::Result<Vec<u8>> {
    loop {
        let (typ, body) = read_raw_record(r).await?;
        match typ {
            20 => continue,
            21 => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "tls: alert from peer")),
            23 => return keys.decrypt(&body),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tls: unexpected record type {other}"),
                ))
            }
        }
    }
}

pub(crate) async fn write_record<W: AsyncWrite + Unpin>(w: &mut W, keys: &mut TrafficKeys, plain: &[u8]) -> io::Result<()> {
    let body = keys.encrypt(plain);
    let mut hdr = [23u8, 3, 3, 0, 0];
    hdr[3] = (body.len() >> 8) as u8;
    hdr[4] = (body.len() & 0xff) as u8;
    let mut framed = Vec::with_capacity(5 + body.len());
    framed.extend_from_slice(&hdr);
    framed.extend_from_slice(&body);
    w.write_all(&framed).await?;
    w.flush().await
}

/// TLS 1.3 stream: record IO is done by two background tasks, while the
/// public side is a pair of channels, so it can be split like a normal socket.
pub struct Tls13Stream {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Vec<u8>,
}

impl Tls13Stream {
    pub(crate) fn new(stream: TcpStream, mut read_keys: TrafficKeys, mut write_keys: TrafficKeys) -> Self {
        let (mut rh, mut wh) = stream.into_split();
        let (tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (out_tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();

        tokio::spawn(async move {
            loop {
                match read_record(&mut rh, &mut read_keys).await {
                    Ok(p) => {
                        if out_tx.send(p).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        tokio::spawn(async move {
            while let Some(p) = in_rx.recv().await {
                if write_record(&mut wh, &mut write_keys, &p).await.is_err() {
                    break;
                }
            }
        });

        Self {
            tx,
            rx,
            pending: Vec::new(),
        }
    }
}

impl AsyncRead for Tls13Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(p)) => self.pending = p,
            }
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tls13Stream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.tx.send(buf.to_vec()).is_err() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "tls: writer gone")));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct RealityClient {
    pub server_pub: [u8; 32],
    pub short_id: Vec<u8>,
}

fn build_client_hello(sni: &str, random: &[u8; 32], eph_pub: &[u8; 32]) -> Vec<u8> {
    let mut ext = Vec::new();
    {
        let name = sni.as_bytes();
        let mut body = Vec::with_capacity(name.len() + 5);
        body.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(name.len() as u16).to_be_bytes());
        body.extend_from_slice(name);
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&body);
    }
    // supported_groups: x25519
    ext.extend_from_slice(&10u16.to_be_bytes());
    ext.extend_from_slice(&4u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&29u16.to_be_bytes());
    // signature_algorithms
    {
        let algs: [u16; 5] = [0x0807, 0x0804, 0x0403, 0x0503, 0x0603];
        ext.extend_from_slice(&13u16.to_be_bytes());
        ext.extend_from_slice(&((algs.len() * 2 + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
        for a in algs {
            ext.extend_from_slice(&a.to_be_bytes());
        }
    }
    // key_share: x25519
    ext.extend_from_slice(&51u16.to_be_bytes());
    // extension data = list_len(2) + entry(group 2 + key_len 2 + key 32) = 38
    ext.extend_from_slice(&(2 + 2 + 2 + 32u16).to_be_bytes());
    // key_share client list length = entry size (group 2 + key_len 2 + key 32) = 36
    ext.extend_from_slice(&(2 + 2 + 32u16).to_be_bytes());
    ext.extend_from_slice(&29u16.to_be_bytes());
    ext.extend_from_slice(&32u16.to_be_bytes());
    ext.extend_from_slice(eph_pub);
    // supported_versions: TLS 1.3
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&3u16.to_be_bytes());
    ext.extend_from_slice(&2u16.to_be_bytes());
    ext.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut msg = Vec::new();
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id placeholder
    msg.extend_from_slice(&3u16.to_be_bytes());
    msg.extend_from_slice(&0x1301u16.to_be_bytes());
    msg.extend_from_slice(&0x1302u16.to_be_bytes());
    msg.extend_from_slice(&0x1303u16.to_be_bytes());
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    msg.extend_from_slice(&ext);
    let len = msg.len() - 4;
    msg[1] = (len >> 16) as u8;
    msg[2] = (len >> 8) as u8;
    msg[3] = (len & 0xff) as u8;
    msg
}

fn seal_reality_session_id(
    reality: &RealityClient,
    random: &[u8; 32],
    eph_secret: &StaticSecret,
    hello_zeroed: &[u8],
    session_id: &mut [u8; 32],
) -> io::Result<()> {
    let shared = eph_secret.diffie_hellman(&PublicKey::from(reality.server_pub));
    let hk = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "reality: hkdf"))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    session_id[0] = 1;
    session_id[1] = 0;
    session_id[2] = 0;
    session_id[3] = 0;
    session_id[4..8].copy_from_slice(&now.to_be_bytes());
    let sid_len = reality.short_id.len().min(8);
    session_id[8..8 + sid_len].copy_from_slice(&reality.short_id[..sid_len]);

    let cipher = Aes256Gcm::new(GenericArray::from_slice(&auth_key));
    let nonce = GenericArray::from_slice(&random[20..32]);
    let sealed = cipher
        .encrypt(nonce, Payload { msg: &session_id[..16], aad: hello_zeroed })
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "reality: seal"))?;
    session_id.copy_from_slice(&sealed[..32]);
    Ok(())
}

fn parse_server_hello(body: &[u8]) -> io::Result<(u16, [u8; 32])> {
    let mut off = 2 + 32;
    let sid_len = body[off] as usize;
    off += 1 + sid_len;
    if off + 2 > body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: short server hello"));
    }
    let cipher = u16::from_be_bytes([body[off], body[off + 1]]);
    off += 3;
    if off + 2 > body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: sh extensions missing"));
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    let end = (off + ext_total).min(body.len());
    let mut server_pub = None;
    while off + 4 <= end {
        let et = u16::from_be_bytes([body[off], body[off + 1]]);
        let el = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + el > end {
            break;
        }
        if et == 51 && el >= 36 && body[off + 2] == 29 {
            let mut p = [0u8; 32];
            p.copy_from_slice(&body[off + 4..off + 36]);
            server_pub = Some(p);
        }
        off += el;
    }
    let p = server_pub.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tls: no x25519 key share"))?;
    Ok((cipher, p))
}

pub async fn connect(mut stream: TcpStream, sni: &str, reality: Option<RealityClient>) -> io::Result<Tls13Stream> {
    let mut rng = OsRng;
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let eph_secret = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_secret);

    let mut hello = build_client_hello(sni, &random, eph_pub.as_bytes());
    let mut session_id = [0u8; 32];
    if let Some(ref r) = reality {
        seal_reality_session_id(r, &random, &eph_secret, &hello, &mut session_id)?;
    } else {
        let mut sid = [0u8; 32];
        rng.fill_bytes(&mut sid);
        hello[39..71].copy_from_slice(&sid);
    }
    let mut zeroed = hello.clone();
    if reality.is_some() {
        hello[39..71].copy_from_slice(&session_id);
        zeroed[39..71].copy_from_slice(&[0u8; 32]);
    }

    let mut rec = Vec::with_capacity(hello.len() + 5);
    rec.extend_from_slice(&[1u8, 3, 1, (hello.len() >> 8) as u8, (hello.len() & 0xff) as u8]);
    rec.extend_from_slice(&hello);
    stream.write_all(&rec).await?;
    stream.flush().await?;

    let mut transcript = hello.clone();

    let (typ, body) = read_raw_record(&mut stream).await?;
    if typ != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: expected server hello"));
    }
    let (cipher_suite, server_pub) = parse_server_hello(&body)?;
    if cipher_suite != 0x1301 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("tls: cipher {cipher_suite:#06x} not implemented"),
        ));
    }
    transcript.extend_from_slice(&body);

    let shared = eph_secret.diffie_hellman(&PublicKey::from(server_pub));
    let zeros = [0u8; 32];
    let early = hkdf_extract(&zeros, &zeros);
    let derived = expand_label(&early, "derived", &[], 32);
    let hs_secret = hkdf_extract(&derived, shared.as_bytes());
    let th = transcript_hash(&transcript);
    let client_hs = expand_label(&hs_secret, "c hs traffic", &th, 32);
    let server_hs = expand_label(&hs_secret, "s hs traffic", &th, 32);
    let mut rkeys = TrafficKeys::from_secret(&server_hs);
    let mut wkeys = TrafficKeys::from_secret(&client_hs);

    let server_finished_key = expand_label(&server_hs, "finished", &[], 32);
    let client_finished_key = expand_label(&client_hs, "finished", &[], 32);

    let mut server_finished = false;
    while !server_finished {
        let plain = read_record(&mut stream, &mut rkeys).await?;
        let mut off = 0usize;
        while off + 4 <= plain.len() {
            let mt = plain[off];
            let ml = ((plain[off + 1] as usize) << 16) | ((plain[off + 2] as usize) << 8) | (plain[off + 3] as usize);
            let end = off + 4 + ml;
            if end > plain.len() {
                break;
            }
            if mt == 20 {
                use hmac::{Hmac, Mac};
                let th_before = transcript_hash(&transcript);
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&server_finished_key).unwrap();
                mac.update(&th_before);
                let expect = mac.finalize().into_bytes();
                if ml != 12 || plain[off + 4..end] != expect[..] {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: server finished mismatch"));
                }
                transcript.extend_from_slice(&plain[off..end]);
                server_finished = true;
            } else {
                transcript.extend_from_slice(&plain[off..end]);
            }
            off = end;
        }
    }

    let derived2 = expand_label(&hs_secret, "derived", &[], 32);
    let master = hkdf_extract(&derived2, &zeros);
    let th_app = transcript_hash(&transcript);
    let client_app = expand_label(&master, "c ap traffic", &th_app, 32);
    let server_app = expand_label(&master, "s ap traffic", &th_app, 32);

    let th_client = transcript_hash(&transcript);
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&client_finished_key).unwrap();
    mac.update(&th_client);
    let verify = mac.finalize().into_bytes().to_vec();
    let mut fin = vec![20u8, 0, 0, 12];
    fin.extend_from_slice(&verify);
    write_record(&mut stream, &mut wkeys, &fin).await?;

    Ok(Tls13Stream::new(
        stream,
        TrafficKeys::from_secret(&server_app),
        TrafficKeys::from_secret(&client_app),
    ))
}

// Keep OwnedReadHalf/OwnedWriteHalf referenced for clarity of the split design.
#[allow(dead_code)]
type _Halves = (OwnedReadHalf, OwnedWriteHalf);
