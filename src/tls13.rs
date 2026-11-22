use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use ml_kem::kem::Decapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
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
    // RFC 8446 7.1 HkdfLabel: uint16 length || opaque label<7..255> || opaque context<0..255>
    let full = format!("tls13 {}", label);
    let mut info = Vec::with_capacity(full.len() + context.len() + 5);
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    // `secret` is already a PRK (the output of HKDF-Extract), so feed it straight
    // into HKDF-Expand. Hkdf::new() would run another Extract over it and derive
    // keys nobody else agrees with.
    let hk = Hkdf::<Sha256>::from_prk(secret).expect("hkdf prk");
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

pub(crate) async fn read_record<R: AsyncRead + Unpin>(r: &mut R, keys: &mut TrafficKeys) -> io::Result<(u8, Vec<u8>)> {
    loop {
        let (typ, body) = read_raw_record(r).await?;
        match typ {
            20 => continue, // compatibility ChangeCipherSpec
            21 => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "tls: alert from peer")),
            23 => {
                let plain = keys.decrypt(&body)?;
                // RFC 8446 5.2: plaintext = content || type || zeros(padding)
                let mut end = plain.len();
                while end > 0 && plain[end - 1] == 0 {
                    end -= 1;
                }
                if end == 0 {
                    continue;
                }
                let inner = plain[end - 1];
                return Ok((inner, plain[..end - 1].to_vec()));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tls: unexpected record type {other}"),
                ))
            }
        }
    }
}

pub(crate) async fn write_record<W: AsyncWrite + Unpin>(
    w: &mut W,
    keys: &mut TrafficKeys,
    inner: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut plain = Vec::with_capacity(payload.len() + 1);
    plain.extend_from_slice(payload);
    plain.push(inner);
    let body = keys.encrypt(&plain);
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
                    Ok((23, p)) => {
                        if out_tx.send(p).is_err() {
                            break;
                        }
                    }
                    Ok((22, _)) => continue, // post-handshake messages are ignored
                    Ok((_, _)) => continue,
                    Err(_) => break,
                }
            }
        });

        tokio::spawn(async move {
            while let Some(p) = in_rx.recv().await {
                if write_record(&mut wh, &mut write_keys, 23, &p).await.is_err() {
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

fn build_client_hello(sni: &str, random: &[u8; 32], eph_pub: &[u8; 32], mlkem_ek: Option<&[u8]>) -> Vec<u8> {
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
    // supported_groups: x25519, plus X25519MLKEM768 when a hybrid share is offered
    let mut groups: Vec<u16> = Vec::new();
    if mlkem_ek.is_some() {
        groups.push(0x11ec);
    }
    groups.push(29);
    ext.extend_from_slice(&10u16.to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2 + 2) as u16).to_be_bytes());
    ext.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        ext.extend_from_slice(&g.to_be_bytes());
    }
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
    // key_share: x25519 entry, plus X25519MLKEM768 (mlkem ek || x25519 pub)
    {
        let mut list = Vec::new();
        // Upstream REALITY scans key shares in order and stops at the first
        // X25519 entry, so the hybrid share has to come first.
        if let Some(ek) = mlkem_ek {
            list.extend_from_slice(&0x11ecu16.to_be_bytes());
            list.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            list.extend_from_slice(ek);
            list.extend_from_slice(eph_pub);
        }
        list.extend_from_slice(&29u16.to_be_bytes());
        list.extend_from_slice(&32u16.to_be_bytes());
        list.extend_from_slice(eph_pub);
        ext.extend_from_slice(&51u16.to_be_bytes());
        ext.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
    }
    // supported_versions: TLS 1.3
    ext.extend_from_slice(&43u16.to_be_bytes());
    ext.extend_from_slice(&3u16.to_be_bytes());
    ext.push(2u8); // supported_versions vector length is a single byte
    ext.extend_from_slice(&0x0304u16.to_be_bytes());

    let mut msg = Vec::new();
    msg.push(1u8);
    msg.extend_from_slice(&[0, 0, 0]);
    msg.extend_from_slice(&0x0303u16.to_be_bytes());
    msg.extend_from_slice(random);
    msg.push(32);
    msg.extend_from_slice(&[0u8; 32]); // session id placeholder
    // RFC 8446 4.1.2: cipher_suites is a vector<uint16>, so its length field
    // counts bytes, not suites. Only 0x1301 is advertised until the
    // SHA-384/AES-256-GCM suites are implemented on both sides.
    msg.extend_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&0x1301u16.to_be_bytes());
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

fn parse_server_hello(body: &[u8]) -> io::Result<(u16, u16, Vec<u8>)> {
    // `body` is a whole handshake message, so skip the 4-byte handshake header
    // (msg_type + uint24 length) before the ServerHello fields.
    let mut off = 4 + 2 + 32;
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
    let mut share: Option<(u16, Vec<u8>)> = None;
    while off + 4 <= end {
        let et = u16::from_be_bytes([body[off], body[off + 1]]);
        let el = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + el > end {
            break;
        }
        if et == 51 && el >= 4 && share.is_none() {
            let group = u16::from_be_bytes([body[off], body[off + 1]]);
            let kl = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
            if off + 4 + kl <= end {
                share = Some((group, body[off + 4..off + 4 + kl].to_vec()));
            }
        }
        off += el;
    }
    let (group, data) = share
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "tls: no key share in server hello"))?;
    Ok((cipher, group, data))
}

pub async fn connect(mut stream: TcpStream, sni: &str, reality: Option<RealityClient>) -> io::Result<Tls13Stream> {
    let mut rng = OsRng;
    let mut random = [0u8; 32];
    rng.fill_bytes(&mut random);
    let eph_secret = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_secret);
    let hybrid = true; // ML-KEM768 key share is always advertised (matches Xray 26.x default).
    let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut OsRng);
    let mlkem_ek_bytes = mlkem_ek.as_bytes();

    let mut hello = build_client_hello(
        sni,
        &random,
        eph_pub.as_bytes(),
        if hybrid { Some(mlkem_ek_bytes.as_slice()) } else { None },
    );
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
    rec.extend_from_slice(&[22u8, 3, 1, (hello.len() >> 8) as u8, (hello.len() & 0xff) as u8]);
    rec.extend_from_slice(&hello);
    stream.write_all(&rec).await?;
    stream.flush().await?;

    let mut transcript = hello.clone();

    let (typ, body) = read_raw_record(&mut stream).await?;
    if typ != 22 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: expected server hello"));
    }
    let (cipher_suite, share_group, share_data) = parse_server_hello(&body)?;
    if cipher_suite != 0x1301 {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("tls: cipher {cipher_suite:#06x} not implemented"),
        ));
    }
    transcript.extend_from_slice(&body);

    // Hybrid key share: X25519MLKEM768 = ML-KEM shared secret || X25519 shared secret
    let shared: Vec<u8> = if share_group == 0x11ec && share_data.len() >= 32 {
        let ct_len = share_data.len() - 32;
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(&share_data[..ct_len])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: bad mlkem ciphertext"))?;
        let ss = mlkem_dk
            .decapsulate(&ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tls: mlkem decapsulate"))?;
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&share_data[ct_len..]);
        let x = eph_secret.diffie_hellman(&PublicKey::from(peer_x));
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&ss[..]);
        out.extend_from_slice(x.as_bytes());
        out
    } else if share_group == 0x001d && share_data.len() == 32 {
        let mut peer_x = [0u8; 32];
        peer_x.copy_from_slice(&share_data);
        eph_secret
            .diffie_hellman(&PublicKey::from(peer_x))
            .as_bytes()
            .to_vec()
    } else {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("tls: unsupported server key share group {share_group:#06x}"),
        ));
    };
    let zeros = [0u8; 32];
    let early = hkdf_extract(&zeros, &zeros);
    let derived = expand_label(&early, "derived", &[], 32);
    let hs_secret = hkdf_extract(&derived, &shared);
    let th = transcript_hash(&transcript);
    let client_hs = expand_label(&hs_secret, "c hs traffic", &th, 32);
    let server_hs = expand_label(&hs_secret, "s hs traffic", &th, 32);
    let mut rkeys = TrafficKeys::from_secret(&server_hs);
    let mut wkeys = TrafficKeys::from_secret(&client_hs);

    let server_finished_key = expand_label(&server_hs, "finished", &[], 32);
    let client_finished_key = expand_label(&client_hs, "finished", &[], 32);

    let mut server_finished = false;
    // Handshake messages may span several records (the Certificate message is
    // routinely 5 kB+), so accumulate plaintext across records and only consume
    // a message once its full length is present. Parsing per record and
    // `break`-ing on a partial message silently drops those bytes and makes the
    // Finished MAC mismatch.
    let mut hsbuf: Vec<u8> = Vec::new();
    while !server_finished {
        let (ct, plain) = read_record(&mut stream, &mut rkeys).await?;
        if ct != 22 {
            continue;
        }
        hsbuf.extend_from_slice(&plain);
        loop {
            if hsbuf.len() < 4 {
                break;
            }
            let ml = ((hsbuf[1] as usize) << 16) | ((hsbuf[2] as usize) << 8) | (hsbuf[3] as usize);
            if hsbuf.len() < 4 + ml {
                break;
            }
            let mt = hsbuf[0];
            let msg = hsbuf[..4 + ml].to_vec();
            if mt == 20 {
                use hmac::{Hmac, Mac};
                let th_before = transcript_hash(&transcript);
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&server_finished_key).unwrap();
                mac.update(&th_before);
                let expect = mac.finalize().into_bytes();
                if ml != 32 || msg[4..] != expect[..] {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "tls: server finished mismatch"));
                }
                transcript.extend_from_slice(&msg);
                server_finished = true;
            } else {
                transcript.extend_from_slice(&msg);
            }
            hsbuf.drain(..4 + ml);
            if server_finished {
                break;
            }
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
    let mut fin = vec![20u8, 0, 0, 32];
    fin.extend_from_slice(&verify);
    write_record(&mut stream, &mut wkeys, 22, &fin).await?;

    Ok(Tls13Stream::new(
        stream,
        TrafficKeys::from_secret(&server_app),
        TrafficKeys::from_secret(&client_app),
    ))
}

// Keep OwnedReadHalf/OwnedWriteHalf referenced for clarity of the split design.
#[allow(dead_code)]
type _Halves = (OwnedReadHalf, OwnedWriteHalf);
