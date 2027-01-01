//! Real cryptographic E2E loopback self-test (`--self-test` & live UI `[自检模式]`).
//!
//! Generates an ephemeral P-256 MFi key + X.509 certificate in memory, starts a real
//! `AirPlayListener` + `CarPlayMediaEngine` + `WebCodecsMediaSink`, connects `FakePhone`
//! over BOTH:
//!   1. Userspace `NcmNetStack` Ethernet/IPv6 loopback (Step 1 Wired USB CarPlay stack)
//!   2. `OsNetStack` TCP loopback + `Iap2WirelessIdentification` (Step 2 Wireless CarPlay stack)
//! Verifies: `/info` (audio-bypass flags), SRP-6a `Pair-Setup`, X25519+Ed25519 `Pair-Verify`,
//! MFiSAP `/auth-setup` P-256 signature, ChaCha20 `ScreenStream` decrypt of real H.264 frames
//! (`avcC.bin` + `frame0..2.h264`), Annex-B SPS+PPS prepend onto IDR frames, and 2-finger
//! HID touch delivery back to `FakePhone`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cars_airplay::{
    AirPlayConfig, AirPlayIdentity, AirPlayMediaHandler, AirPlaySession, AirPlaySessionListener,
    CarPlayMediaEngine, MediaSink, PairingStore,
};
use cars_core::net::{NetStack, OsNetStack, ScopedAddress};
use cars_core::{Closeable, no_diag};
use cars_crypto::{OsRandom, RandomSource};
use cars_iap2::{Iap2IdentificationConfig, Iap2WirelessIdentification, Iap2WirelessLinkRole};
use cars_mfi::{LocalMfiAuthenticationClient, MfiAuthenticator};
use cars_plist::Value;
use cars_session::carplay::config::CarPlayConfig;
use cars_session::carplay::link::{CarPlayLinks, reporting_feedback};
use cars_session::listener::{AirPlayListener, SessionFactory};
use cars_session::phone::{Dock, Insets, PhoneLink, ScreenSpec, TouchMode, TouchPoint};
use cars_session::SessionConfig;
use cars_testkit::fake_phone::FakePhone;
use cars_usb::ncm::netstack::NcmNetStack;
use cars_usb::{EthernetLink, UsbError};
use cms::cert::x509::der::asn1::{BitString, GeneralizedTime, UtcTime};
use cms::cert::x509::der::oid::db::rfc5912::ECDSA_WITH_SHA_256;
use cms::cert::x509::der::{Decode, Encode};
use cms::cert::x509::serial_number::SerialNumber;
use cms::cert::x509::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use cms::cert::x509::time::{Time, Validity};
use cms::cert::x509::{Certificate, TbsCertificate, Version};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use parking_lot::Mutex;

use crate::media_ws::{WS_TAG_VIDEO_FRAME, WebCodecsMediaSink, inspect_annex_b};
use crate::{PhaseArbiter, ResilientPairRecords, VERSION, count_lockdown_pair_records, format_apple_usb_diagnosis};

const AVCC: &[u8] = include_bytes!("../../testdata/h264/avcC.bin");
const FRAMES: [&[u8]; 3] = [
    include_bytes!("../../testdata/h264/frame0.h264"),
    include_bytes!("../../testdata/h264/frame1.h264"),
    include_bytes!("../../testdata/h264/frame2.h264"),
];

const NCM_RECEIVER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0a];
const NCM_PHONE_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x0b];

pub struct EphemeralMfi {
    pub authenticator: Arc<dyn MfiAuthenticator>,
    pub certificate: Vec<u8>,
    pub signatures: Arc<AtomicUsize>,
}

pub fn generate_ephemeral_mfi() -> Result<EphemeralMfi, String> {
    let key = loop {
        let mut scalar = [0u8; 32];
        OsRandom.fill(&mut scalar);
        if let Ok(key) = SigningKey::from_slice(&scalar) {
            break key;
        }
    };
    let public_key = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| format!("spki: {e}"))?;
    let algorithm = AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA_256,
        parameters: None,
    };
    let name = "CN=PlaidBox CarPlay Loopback SelfTest"
        .parse::<cms::cert::x509::name::Name>()
        .map_err(|e| format!("name: {e}"))?;
    let tbs_certificate = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(1u32),
        signature: algorithm.clone(),
        issuer: name.clone(),
        validity: Validity {
            not_before: Time::UtcTime(UtcTime::from_unix_duration(Duration::ZERO).unwrap()),
            not_after: Time::GeneralTime(
                GeneralizedTime::from_unix_duration(Duration::from_secs(4_102_444_800)).unwrap(),
            ),
        },
        subject: name,
        subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(public_key.as_bytes())
            .map_err(|e| format!("spki der: {e}"))?,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let tbs_der = tbs_certificate.to_der().map_err(|e| format!("tbs der: {e}"))?;
    let signature: Signature = key.sign(&tbs_der);
    let certificate = Certificate {
        tbs_certificate,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(signature.to_der().as_bytes()).map_err(|e| format!("sig bs: {e}"))?,
    }
    .to_der()
    .map_err(|e| format!("cert der: {e}"))?;

    let pkcs8_der = key
        .to_pkcs8_der()
        .map_err(|e| format!("pkcs8: {e}"))?
        .as_bytes()
        .to_vec();
    let signatures = Arc::new(AtomicUsize::new(0));
    let counter = signatures.clone();
    let authenticator = LocalMfiAuthenticationClient::load(
        &pkcs8_der,
        &certificate,
        Arc::new(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        }),
    )
    .map_err(|e| format!("mfi load: {e}"))?;

    Ok(EphemeralMfi {
        authenticator: Arc::new(authenticator),
        certificate,
        signatures,
    })
}

struct MemoryEthernet {
    mac: [u8; 6],
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
    closed: AtomicBool,
}

impl EthernetLink for MemoryEthernet {
    fn host_mac(&self) -> Option<[u8; 6]> {
        Some(self.mac)
    }

    fn send(&self, frame: &[u8], timeout_millis: u64) -> Result<(), UsbError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(UsbError::DeviceUnavailable("closed".into()));
        }
        self.tx
            .send_timeout(frame.to_vec(), Duration::from_millis(timeout_millis))
            .map_err(|_| UsbError::TimedOut("queue full".into()))
    }

    fn recv(&self, timeout_millis: u64) -> Result<Option<Vec<u8>>, UsbError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(UsbError::DeviceUnavailable("closed".into()));
        }
        match self.rx.recv_timeout(Duration::from_millis(timeout_millis)) {
            Ok(frame) => Ok(Some(frame)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(UsbError::DeviceUnavailable("peer closed".into())),
        }
    }

    fn link_opened_at_nanos(&self) -> Option<u64> {
        None
    }

    fn traffic_summary(&self, _air_play_port: Option<u16>) -> String {
        String::new()
    }

    fn connection_attempt_since(&self, _port: u16, _since_nanos: u64) -> bool {
        false
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

struct TestListener {
    links: Arc<CarPlayLinks>,
    active: AtomicUsize,
}

impl AirPlaySessionListener for TestListener {
    fn on_session_active(&self, session: &Arc<AirPlaySession>) {
        self.links.active(session);
        self.active.fetch_add(1, Ordering::SeqCst);
    }

    fn on_session_ended(&self, session: &Arc<AirPlaySession>) {
        self.links.ended(session);
    }
}

fn length_prefixed(frame: &[u8]) -> Vec<u8> {
    // Convert Annex-B fixture to 4-byte length-prefixed AVCC NALU for FakePhone sender
    let mut nalus = Vec::new();
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 < frame.len() {
        if i + 4 <= frame.len() && frame[i] == 0 && frame[i + 1] == 0 && frame[i + 2] == 0 && frame[i + 3] == 1 {
            starts.push((i, 4));
            i += 4;
        } else if frame[i] == 0 && frame[i + 1] == 0 && frame[i + 2] == 1 {
            starts.push((i, 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    if starts.is_empty() {
        nalus.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        nalus.extend_from_slice(frame);
        return nalus;
    }
    for idx in 0..starts.len() {
        let s = starts[idx].0 + starts[idx].1;
        let e = if idx + 1 < starts.len() { starts[idx + 1].0 } else { frame.len() };
        if e > s {
            let slice = &frame[s..e];
            nalus.extend_from_slice(&(slice.len() as u32).to_be_bytes());
            nalus.extend_from_slice(slice);
        }
    }
    nalus
}

fn ntp_now() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs().wrapping_add(2_208_988_800);
    let frac = ((u128::from(dur.subsec_nanos()) << 32) / 1_000_000_000) as u64;
    (secs << 32) | (frac & 0xffff_ffff)
}

fn build_session_factory(
    net: Arc<dyn NetStack>,
    air_play: AirPlayConfig,
    identity: AirPlayIdentity,
    pairings: Arc<PairingStore>,
    mfi: Arc<dyn MfiAuthenticator>,
    listener: Arc<dyn AirPlaySessionListener>,
    media: Arc<dyn AirPlayMediaHandler>,
) -> SessionFactory {
    Arc::new(move |conn| {
        AirPlaySession::new(
            conn,
            net.clone(),
            air_play.clone(),
            identity.clone(),
            pairings.clone(),
            Some(mfi.clone()),
            listener.clone(),
            media.clone(),
            Arc::new(OsRandom),
        )
    })
}

fn run_single_loopback(use_ncm: bool) -> Result<usize, String> {
    let mfi = generate_ephemeral_mfi()?;
    let identity = AirPlayIdentity::generate(&OsRandom);
    let pairings = Arc::new(PairingStore::new(None));
    let sink = WebCodecsMediaSink::new();
    let sink_kf = sink.clone();
    let links = Arc::new(CarPlayLinks::new(
        Arc::new(move |_| sink_kf.request_keyframe()),
        Arc::new(|_| {}),
    ));
    let sess_listener = Arc::new(TestListener {
        links: links.clone(),
        active: AtomicUsize::new(0),
    });
    let heard = links.clone();
    let media = reporting_feedback(
        CarPlayMediaEngine::new(sink.clone() as Arc<dyn MediaSink>, true),
        Arc::new(move |s| heard.heard(s)),
    );

    let cfg = SessionConfig {
        device_name: "PlaidBox CarPlay".to_owned(),
        car_label: "Tesla".to_owned(),
        car_icons: Vec::new(),
        screen: ScreenSpec {
            width: 1280,
            height: 720,
            fps: 60,
            physical_mm: (240, 135),
            safe: Insets::default(),
            rounded_corners: false,
            dock: Dock::Auto,
            touch: TouchMode::Swipe,
            draw_outside_safe: true,
        },
        cluster: None,
        identity: identity.clone(),
        pairings: pairings.clone(),
        wifi: None,
        iphone_bluetooth_address: None,
        hevc: false,
        microphone: true,
        buffered_music: true,
        speech_without_8_and_16_khz: false,
        right_hand_drive: false,
        join_timeout_millis: 15_000,
    };
    let air_play = CarPlayConfig::air_play(&cfg).map_err(|e| format!("air_play cfg: {e}"))?;

    // Also verify wireless iAP2 identification config builds cleanly
    let mut wireless_id = Iap2IdentificationConfig::new(
        "PlaidBox CarPlay",
        "PlaidBox",
        "Tesla-INFOZ",
        "PLAIDBOX-0001",
        "1.0.0",
        "1.0",
        3,
    );
    wireless_id.wireless = Some(
        Iap2WirelessIdentification::new("02:00:00:00:00:01", "PlaidBox-5G")
            .map_err(|e| format!("wireless id: {e}"))?,
    );
    let _ = Iap2WirelessLinkRole::BluetoothBootstrap;
    let _ = wireless_id;

    let (receiver_net, phone_net, bind_addr, ncm_guard): (
        Arc<dyn NetStack>,
        Arc<dyn NetStack>,
        ScopedAddress,
        Vec<Arc<NcmNetStack>>,
    ) = if use_ncm {
        let (tx_r, rx_r) = crossbeam_channel::bounded(2048);
        let (tx_p, rx_p) = crossbeam_channel::bounded(2048);
        let recv_stack = NcmNetStack::start(
            Arc::new(MemoryEthernet {
                mac: NCM_RECEIVER_MAC,
                tx: tx_p,
                rx: rx_r,
                closed: AtomicBool::new(false),
            }),
            NCM_RECEIVER_MAC,
            no_diag(),
        )
        .map_err(|e| format!("ncm recv: {e}"))?;
        let phone_stack = NcmNetStack::start(
            Arc::new(MemoryEthernet {
                mac: NCM_PHONE_MAC,
                tx: tx_r,
                rx: rx_p,
                closed: AtomicBool::new(false),
            }),
            NCM_PHONE_MAC,
            no_diag(),
        )
        .map_err(|e| format!("ncm phone: {e}"))?;
        let bind = ScopedAddress::new(IpAddr::V6(recv_stack.host_address()), 0);
        (
            recv_stack.clone(),
            phone_stack.clone(),
            bind,
            vec![recv_stack, phone_stack],
        )
    } else {
        let os = OsNetStack::shared();
        (
            os.clone(),
            os,
            ScopedAddress::unscoped(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Vec::new(),
        )
    };

    let listener = AirPlayListener::new(
        receiver_net.clone(),
        vec![bind_addr],
        0,
        build_session_factory(
            receiver_net.clone(),
            air_play,
            identity.clone(),
            pairings.clone(),
            mfi.authenticator.clone(),
            sess_listener.clone(),
            media,
        ),
        Arc::new(|_| {}),
    );
    let port = listener.start().map_err(|e| format!("listener start: {e}"))?;
    let remote = match bind_addr.address() {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), port),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0)),
    };

    let phone_id = AirPlayIdentity::generate(&OsRandom);
    let mut phone = FakePhone::connect_with_identity(phone_net, None, remote, phone_id, Arc::new(OsRandom))
        .map_err(|e| format!("fake phone connect: {e}"))?;

    let info = phone.info().map_err(|e| format!("info: {e}"))?;
    let Some(Value::Array(audio_formats)) = info.get("audioFormats") else {
        return Err("missing audioFormats array in /info".to_owned());
    };
    if audio_formats.len() < 10 {
        return Err(format!("expected >=10 audioFormats entries, got {}", audio_formats.len()));
    }
    if !matches!(info.get("audioLatencies"), Some(Value::Array(arr)) if !arr.is_empty()) {
        return Err("missing audioLatencies array in /info".to_owned());
    }
    if !matches!(info.get("mainBufferedInfo"), Some(Value::Dict(_))) {
        return Err("missing mainBufferedInfo dict in /info".to_owned());
    }
    for req_audio_type in ["compatibility", "default", "telephony", "speechRecognition"] {
        let has_input = audio_formats.iter().any(|entry| {
            let Value::Dict(d) = entry else { return false };
            let t = d.get("type").and_then(Value::as_i64);
            let at = match d.get("audioType") {
                Some(Value::String(s)) => Some(s.as_str()),
                _ => None,
            };
            t == Some(100) && at == Some(req_audio_type) && d.contains_key("audioInputFormats")
        });
        if !has_input {
            return Err(format!(
                "/info audioFormats type=100 audioType={req_audio_type} missing audioInputFormats"
            ));
        }
    }
    let acc = phone.pair_setup().map_err(|e| format!("pair_setup: {e}"))?;
    phone.pair_verify(&acc).map_err(|e| format!("pair_verify: {e}"))?;
    let auth = phone.auth_setup().map_err(|e| format!("auth_setup: {e}"))?;
    if auth.certificate != mfi.certificate || auth.signature.len() != 64 {
        return Err("MFiSAP /auth-setup signature verification failed".to_owned());
    }
    if mfi.signatures.load(Ordering::SeqCst) < 1 {
        return Err("MFi authenticator was not invoked".to_owned());
    }
    let setup = phone.setup_session(false, &[]).map_err(|e| format!("setup_session: {e}"))?;
    phone.connect_events(setup.event_port).map_err(|e| format!("connect_events: {e}"))?;
    phone.record().map_err(|e| format!("record: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while sess_listener.active.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if sess_listener.active.load(Ordering::SeqCst) == 0 {
        return Err("AirPlay session did not become active".to_owned());
    }

    let mut screen = phone.setup_screen(1).map_err(|e| format!("setup_screen: {e}"))?;
    screen.send_config(AVCC).map_err(|e| format!("send_config: {e}"))?;
    for f in FRAMES {
        screen
            .send_frame(ntp_now(), &length_prefixed(f))
            .map_err(|e| format!("send_frame: {e}"))?;
    }

    let f_deadline = Instant::now() + Duration::from_secs(5);
    while sink.stats().frames_total < 3 && Instant::now() < f_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let st = sink.stats();
    if st.frames_total < 3 {
        return Err(format!("expected >=3 decoded video frames, got {}", st.frames_total));
    }
    let idr = sink
        .cached_idr_packet()
        .ok_or_else(|| "missing cached Annex-B IDR frame".to_owned())?;
    if idr.first() != Some(&WS_TAG_VIDEO_FRAME) {
        return Err("unexpected cached IDR tag".to_owned());
    }
    let (is_idr, has_sps) = inspect_annex_b(&idr[10..], false);
    if !is_idr || !has_sps {
        return Err(format!("cached IDR must carry SPS+IDR (is_idr={is_idr}, has_sps={has_sps})"));
    }

    // Verify encrypted CarPlay audio stream setup & RTP delivery (48kHz 16-bit stereo LPCM, 0x8000)
    let mut audio = phone
        .setup_audio(100, 2, "media", 0x8000)
        .map_err(|e| format!("setup_audio: {e}"))?;
    let pcm_frame = vec![0x01u8; 240 * 4];
    for _ in 0..3 {
        audio
            .send_packet(&pcm_frame, 240)
            .map_err(|e| format!("audio send_packet: {e}"))?;
    }
    let a_deadline = Instant::now() + Duration::from_secs(2);
    while sink.stats().audio_packets_total < 3 && Instant::now() < a_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let st_audio = sink.stats();
    if st_audio.audio_packets_total < 3 || st_audio.audio_desc.is_empty() {
        return Err(format!(
            "expected >=3 audio RTP packets and non-empty audio_desc, got count={} desc={:?}",
            st_audio.audio_packets_total, st_audio.audio_desc
        ));
    }

    // Verify 2-finger HID touch reaches FakePhone
    let link = links.live().ok_or_else(|| "missing live link".to_owned())?;
    let control = link.control();
    let touch_pts = [
        TouchPoint { id: 0, x: 0.30, y: 0.45, down: true },
        TouchPoint { id: 1, x: 0.70, y: 0.55, down: true },
    ];
    let mut got_hid = false;
    let t_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < t_deadline {
        control.touch(&touch_pts);
        if let Ok(Some(ev)) = phone.recv_event(Duration::from_millis(150)) {
            if ev.command_type == "hidSendReport" {
                got_hid = true;
                break;
            }
        }
    }
    if !got_hid {
        return Err("2-finger HID touch did not arrive at FakePhone".to_owned());
    }

    let _ = phone.teardown_streams(&[110, 100]);
    drop(audio);
    drop(screen);
    let _ = phone.teardown();
    listener.close();
    for s in ncm_guard {
        s.close();
    }
    Ok(st.frames_total as usize)
}

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn selftest_pair_records() -> Result<(), String> {
    use cars_usb::{LockdownPairRecord, PairRecordSource};
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let unique = SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "carplay-d-selftest-pr-{}-{unique}",
        std::process::id()
    ));
    let _guard = TempDirGuard(root.clone());
    let ldir = root.join("lockdown");
    std::fs::create_dir_all(&ldir).map_err(|e| format!("create tmp lockdown dir: {e}"))?;

    // 1. Corrupt primary <udid>.pairrecord must self-heal (quarantine/remove + return Ok(None))
    let corrupt_primary = ldir.join("UDID-CORRUPT-01.pairrecord");
    std::fs::write(&corrupt_primary, b"lockdown_host_id=deadbeef\ntruncated_no_equals")
        .map_err(|e| format!("write corrupt primary: {e}"))?;
    let pr1 = ResilientPairRecords::new(&ldir, Some("UDID-CORRUPT-01"), None)
        .map_err(|e| format!("new pr1: {e}"))?;
    match pr1.load() {
        Ok(None) => {}
        other => return Err(format!("corrupt primary load expected Ok(None), got {other:?}")),
    }
    if corrupt_primary.exists() || count_lockdown_pair_records(&root) != 0 {
        return Err("corrupt primary .pairrecord was not quarantined/removed".to_owned());
    }

    // 2. Corrupt legacy iphone.pairrecord when loading with UDID must self-heal
    let corrupt_legacy = ldir.join("iphone.pairrecord");
    std::fs::write(&corrupt_legacy, b"\xff\xfe\xfdnot-utf8")
        .map_err(|e| format!("write corrupt legacy: {e}"))?;
    let pr2 = ResilientPairRecords::new(&ldir, Some("UDID-CORRUPT-02"), None)
        .map_err(|e| format!("new pr2: {e}"))?;
    match pr2.load() {
        Ok(None) => {}
        other => return Err(format!("corrupt legacy load expected Ok(None), got {other:?}")),
    }
    if corrupt_legacy.exists() || count_lockdown_pair_records(&root) != 0 {
        return Err("corrupt legacy iphone.pairrecord was not quarantined/removed".to_owned());
    }

    // 3. Corrupt single fallback candidate when udid=None must self-heal
    let corrupt_single = ldir.join("UDID-SINGLE-BAD.pairrecord");
    std::fs::write(&corrupt_single, b"lockdown_host_id=nothex!!!")
        .map_err(|e| format!("write corrupt single: {e}"))?;
    let pr3 = ResilientPairRecords::new(&ldir, None, None).map_err(|e| format!("new pr3: {e}"))?;
    match pr3.load() {
        Ok(None) => {}
        other => return Err(format!("corrupt single fallback expected Ok(None), got {other:?}")),
    }
    if corrupt_single.exists() || count_lockdown_pair_records(&root) != 0 {
        return Err("corrupt single fallback .pairrecord was not quarantined/removed".to_owned());
    }

    // 4. Valid legacy iphone.pairrecord migrates atomically to <udid>.pairrecord and removes legacy file
    let valid_rec = LockdownPairRecord::restore(
        "HOST-TEST-1015",
        "BUID-TEST-1015",
        "aa:bb:cc:dd:ee:ff",
        b"synthetic-pub-key",
        b"synthetic-dev-cert",
        b"synthetic-host-key",
        b"synthetic-host-cert",
        b"synthetic-root-key",
        b"synthetic-root-cert",
    )
    .map_err(|e| format!("restore synthetic pairrecord: {e}"))?;
    pr3.save(&valid_rec).map_err(|e| format!("save legacy pairrecord: {e}"))?;
    if !ldir.join("iphone.pairrecord").is_file() {
        return Err("expected iphone.pairrecord after legacy save".to_owned());
    }
    let pr_mig = ResilientPairRecords::new(&ldir, Some("UDID-MIG-01"), None)
        .map_err(|e| format!("new pr_mig: {e}"))?;
    let loaded = pr_mig
        .load()
        .map_err(|e| format!("migrate load: {e}"))?
        .ok_or_else(|| "expected migrated pairrecord, got None".to_owned())?;
    if loaded.to_stored() != valid_rec.to_stored() {
        return Err("migrated pairrecord bytes mismatch".to_owned());
    }
    if !ldir.join("UDID-MIG-01.pairrecord").is_file() {
        return Err("expected UDID-MIG-01.pairrecord after migration".to_owned());
    }
    if ldir.join("iphone.pairrecord").exists() {
        return Err("legacy iphone.pairrecord was not removed after atomic migration".to_owned());
    }

    // 5. Multi-phone udid=None fallback: with 2 valid <udid>.pairrecord files, returns the newest-modified valid one
    std::thread::sleep(Duration::from_millis(25));
    let newer_rec = LockdownPairRecord::restore(
        "HOST-TEST-NEWEST",
        "BUID-TEST-NEWEST",
        "aa:bb:cc:dd:ee:02",
        b"synthetic-pub-key-2",
        b"synthetic-dev-cert-2",
        b"synthetic-host-key-2",
        b"synthetic-host-cert-2",
        b"synthetic-root-key-2",
        b"synthetic-root-cert-2",
    )
    .map_err(|e| format!("restore newer pairrecord: {e}"))?;
    let pr_second = ResilientPairRecords::new(&ldir, Some("UDID-MIG-02"), None)
        .map_err(|e| format!("new pr_second: {e}"))?;
    pr_second
        .save(&newer_rec)
        .map_err(|e| format!("save second pairrecord: {e}"))?;
    if count_lockdown_pair_records(&root) != 2 {
        return Err(format!(
            "expected 2 lockdown pairrecords, got {}",
            count_lockdown_pair_records(&root)
        ));
    }
    match pr3.load() {
        Ok(Some(rec)) if rec.host_id() == "HOST-TEST-NEWEST" => {}
        other => return Err(format!("multi-phone udid=None expected newest record HOST-TEST-NEWEST, got {other:?}")),
    }

    // 6. Corrupt legacy iphone.pairrecord with udid=None must quarantine iphone.pairrecord and still fall through to newest valid <udid>.pairrecord
    std::fs::write(ldir.join("iphone.pairrecord"), b"CORRUPT_LEGACY_PLIST")
        .map_err(|e| format!("write corrupt iphone.pairrecord: {e}"))?;
    match pr3.load() {
        Ok(Some(rec)) if rec.host_id() == "HOST-TEST-NEWEST" => {}
        other => return Err(format!("corrupt iphone.pairrecord blocked udid=None fallback: {other:?}")),
    }
    if ldir.join("iphone.pairrecord").exists() {
        return Err("corrupt iphone.pairrecord was not quarantined during udid=None fallback".to_owned());
    }
    Ok(())
}

fn selftest_phase_arbiter() -> Result<(), String> {
    let mut arb = PhaseArbiter::new("BOOTING", "boot");

    // 1. Wired Trust / Locked / iAP2 Auth must NOT be clobbered by Wireless status ticks
    arb.on_wired_status("LOCKDOWN_TRUST", "请点击信任", true);
    arb.on_wireless_status("BT_CALLING", "蓝牙呼叫中", true);
    arb.on_wireless_status("WAIT_WIRELESS", "无线等待中", true);
    arb.on_wireless_status("WAITING", "无线重试", true);
    if arb.snapshot().0 != "LOCKDOWN_TRUST" {
        return Err(format!("wireless clobbered LOCKDOWN_TRUST -> {}", arb.snapshot().0));
    }
    if !arb.should_suppress_wireless_watcher(true) {
        return Err("watcher should be suppressed during LOCKDOWN_TRUST".to_owned());
    }

    arb.on_wired_status("IPHONE_LOCKED", "手机已锁屏", true);
    arb.on_wireless_status("BT_CALLING", "蓝牙呼叫中", true);
    if arb.snapshot().0 != "IPHONE_LOCKED" {
        return Err(format!("wireless clobbered IPHONE_LOCKED -> {}", arb.snapshot().0));
    }

    arb.on_wired_status("IAP2_MFI_AUTH", "正在握手", true);
    arb.on_wireless_status("WAITING", "无线等待", true);
    if arb.snapshot().0 != "IAP2_MFI_AUTH" {
        return Err(format!("wireless clobbered IAP2_MFI_AUTH -> {}", arb.snapshot().0));
    }

    // 2. Brief 0x52 re-enumeration gap (apple_usb_present=false right after IAP2_MFI_AUTH) stays protected
    arb.on_wireless_status("BT_CALLING", "蓝牙呼叫中", false);
    if arb.snapshot().0 != "IAP2_MFI_AUTH" {
        return Err(format!(
            "wireless clobbered IAP2_MFI_AUTH during brief re-enum -> {}",
            arb.snapshot().0
        ));
    }

    // 3. Wired STREAMING suppresses wireless watcher & ignores wireless disconnect/status
    arb.set_transport_streaming("wired_usb", "有线投屏中");
    if !arb.should_suppress_wireless_watcher(true) {
        return Err("watcher must be suppressed while wired_usb is streaming".to_owned());
    }
    if arb.clear_transport("wireless", "WAIT_WIRELESS", "无线断开") {
        return Err("wireless clear_transport must NOT clear active wired_usb".to_owned());
    }
    arb.on_wireless_status("WAIT_WIRELESS", "无线待机", true);
    if arb.snapshot().0 != "STREAMING" || arb.connected_transport() != "wired_usb" {
        return Err(format!("wired STREAMING corrupted: {:?}", arb.snapshot()));
    }

    // 4. Wired disconnect cleanly restores phase & lets wireless resume immediately
    if !arb.clear_transport("wired_usb", "WAIT_CABLE", "等待插线") {
        return Err("wired_usb clear_transport should succeed".to_owned());
    }
    if arb.connected_transport() != "none" || arb.should_suppress_wireless_watcher(false) {
        return Err("wireless watcher remained suppressed after wired disconnect".to_owned());
    }
    arb.on_wireless_status("BT_CALLING", "蓝牙呼叫中", false);
    if arb.snapshot().0 != "BT_CALLING" {
        return Err(format!("wireless could not resume after wired disconnect: {:?}", arb.snapshot()));
    }
    arb.on_wireless_status("WIFI_JOINING", "Wi-Fi 接入中", false);
    arb.on_wired_status("WAIT_CABLE", "等待插线", false);
    if arb.snapshot().0 != "WIFI_JOINING" {
        return Err(format!("idle wired clobbered active WIFI_JOINING: {:?}", arb.snapshot()));
    }

    // 5. Unplugging USB mid-Trust must NOT lock out wireless
    arb.on_wired_status("LOCKDOWN_TRUST", "请点击信任", true);
    arb.on_wired_status("WAITING", "有线断开", false);
    arb.on_wireless_status("BT_CALLING", "蓝牙呼叫中", false);
    if arb.snapshot().0 != "BT_CALLING" {
        return Err(format!(
            "wired unplug mid-Trust locked out wireless: {:?}",
            arb.snapshot()
        ));
    }

    // 6. Grace-window refresh during >8s Trust/passcode entry + 2s re-enum survival + >8s silent unplug expiry
    {
        let mut g = PhaseArbiter::new("WAIT_CABLE", "等待插线");
        let t0 = Instant::now();
        g.on_wired_status_at("LOCKDOWN_TRUST", "请点击信任", true, t0);
        // 12s later (user took 12s unlocking & typing 6-digit passcode while USB stayed plugged in):
        let t12 = t0 + Duration::from_secs(12);
        g.expire_stale_wired_bringup_at(true, t12);
        // At t=14s, 0x52 drops D+/D- for 2s re-enumeration (apple_usb_present=false): must STAY protected!
        let t14 = t0 + Duration::from_secs(14);
        g.expire_stale_wired_bringup_at(false, t14);
        g.on_wireless_status_at("BT_CALLING", "蓝牙呼叫中", false, t14);
        if !g.wired_active_bringup_at(false, t14) || g.snapshot().0 != "LOCKDOWN_TRUST" {
            return Err(format!(
                "WIRED_REENUM_GRACE expired prematurely during 0x52 re-enum after 12s Trust: {:?}",
                g.snapshot()
            ));
        }
        // At t=21s (9s of actual USB absence since t12): silent unplug must expire and yield to wireless!
        let t21 = t0 + Duration::from_secs(21);
        g.expire_stale_wired_bringup_at(false, t21);
        if g.wired_active_bringup_at(false, t21) || g.snapshot().0 == "LOCKDOWN_TRUST" {
            return Err(format!(
                "stale LOCKDOWN_TRUST did not expire after 9s USB absence: {:?}",
                g.snapshot()
            ));
        }
    }

    // 7. Cross-transport handoff must NEVER resurrect phantom STREAMING or leave wireless suppressed
    {
        let mut h = PhaseArbiter::new("WAIT_CABLE", "等待插线");
        // 7a: Wireless streaming -> Wired takes over -> Wireless ends -> Wired ends
        h.set_transport_streaming("wireless", "无线投屏中");
        h.set_transport_streaming("wired_usb", "有线投屏中");
        if h.clear_transport("wireless", "WAIT_WIRELESS", "无线断开") {
            return Err("displaced wireless clear_transport must return false".to_owned());
        }
        if !h.clear_transport("wired_usb", "WAIT_CABLE", "等待插线") {
            return Err("active wired_usb clear_transport must return true".to_owned());
        }
        if h.snapshot().0 == "STREAMING" || h.connected_transport() != "none" {
            return Err(format!(
                "wireless->wired->disconnect resurrected phantom STREAMING: {:?}",
                h.snapshot()
            ));
        }

        // 7b: Wired streaming -> Wireless takes over -> Wired ends -> Wireless ends (even with USB still plugged in)
        h.set_transport_streaming("wired_usb", "有线投屏中");
        h.set_transport_streaming("wireless", "无线投屏中");
        if h.clear_transport("wired_usb", "WAIT_CABLE", "等待插线") {
            return Err("displaced wired_usb clear_transport must return false".to_owned());
        }
        if !h.clear_transport("wireless", "WAIT_WIRELESS", "无线断开") {
            return Err("active wireless clear_transport must return true".to_owned());
        }
        if h.snapshot().0 == "STREAMING"
            || h.connected_transport() != "none"
            || h.should_suppress_wireless_watcher(true)
        {
            return Err(format!(
                "wired->wireless->disconnect resurrected STREAMING or kept watcher suppressed: {:?}",
                h.snapshot()
            ));
        }
    }

    // 8. Non-contradictory USB diagnosis even when lockdown_paired=true (e.g. another phone paired)
    let diag_trust = format_apple_usb_diagnosis("05ac:12a8", "iPhone", "480M", "LOCKDOWN_TRUST", "trust", true, true);
    if !diag_trust.contains("信任此电脑") || diag_trust.contains("配对就绪") {
        return Err(format!("contradictory LOCKDOWN_TRUST diagnosis: {diag_trust}"));
    }
    let diag_lock = format_apple_usb_diagnosis("05ac:12a8", "iPhone", "480M", "IPHONE_LOCKED", "locked", true, true);
    if !diag_lock.contains("解锁") {
        return Err(format!("missing unlock guidance in IPHONE_LOCKED diagnosis: {diag_lock}"));
    }
    let diag_auth = format_apple_usb_diagnosis("05ac:12a8", "iPhone", "480M", "IAP2_MFI_AUTH", "auth", true, true);
    if !diag_auth.contains("iAP2") || !diag_auth.contains("请勿拔线") {
        return Err(format!("missing auth guidance in IAP2_MFI_AUTH diagnosis: {diag_auth}"));
    }
    Ok(())
}

fn selftest_media_sink_reset() -> Result<(), String> {
    let sink = WebCodecsMediaSink::new();
    let gen0 = sink.decoder_generation();
    sink.on_video_config(110, AVCC);
    let gen1 = sink.decoder_generation();
    if gen1 <= gen0 || !sink.has_param_sets() {
        return Err("on_video_config did not advance generation or store SPS/PPS".to_owned());
    }
    sink.on_video_frame(110, FRAMES[0].to_vec(), 1_000_000, 1_000_000);
    if !sink.is_stream_active() || sink.cached_idr_packet().is_none() {
        return Err("IDR frame did not activate stream or cache IDR".to_owned());
    }

    let mut vrx = sink.subscribe();
    sink.clear_stream();
    let gen2 = sink.decoder_generation();
    if sink.is_stream_active() || sink.cached_idr_packet().is_some() || sink.has_param_sets() || gen2 <= gen1 {
        return Err(format!(
            "clear_stream did not wipe stale video state (active={} idr={} params={} gen={gen1}->{gen2})",
            sink.is_stream_active(),
            sink.cached_idr_packet().is_some(),
            sink.has_param_sets()
        ));
    }
    // Drain codec-reset packet emitted by clear_stream()
    let _ = vrx.try_recv();

    // Orphan non-IDR delta frame (frame1) after clear_stream must be dropped until an IDR arrives
    sink.on_video_frame(110, FRAMES[1].to_vec(), 2_000_000, 2_000_000);
    if sink.is_stream_active() || vrx.try_recv().is_ok() {
        return Err("orphan non-IDR frame leaked after clear_stream()".to_owned());
    }

    // Fresh IDR frame activates stream and broadcasts cleanly
    sink.on_video_config(110, AVCC);
    let _ = vrx.try_recv();
    sink.on_video_frame(110, FRAMES[0].to_vec(), 3_000_000, 3_000_000);
    if !sink.is_stream_active() || vrx.try_recv().is_err() {
        return Err("fresh IDR after clear_stream was not delivered".to_owned());
    }
    Ok(())
}

fn selftest_diag_redaction() -> Result<(), String> {
    use crate::redact_diag_line;
    // 0. UTF-8 Chinese startup log line must never panic
    let s0 = redact_diag_line("[16:43:02] PlaidBox carplay-d v1.0.16 启动 (pid=1234)");
    if !s0.contains("启动") || !s0.contains("[16:43:02]") {
        return Err(format!("Chinese startup log damaged: {s0}"));
    }
    // 1. Hyphen-adjacent 8-16 UDIDs (both prefix and suffix)
    let s1 = redact_diag_line("[16:43:02] id-00008110-0011223344556677 UDID-00008110-0011223344556677-corrupt");
    if s1.contains("001122334455") || !s1.contains("[16:43:02]") || !s1.contains("000081***6677") {
        return Err(format!("UDID redaction failed: {s1}"));
    }
    // 2. 40-hex & 24-hex UDIDs
    let s2 = redact_diag_line("serial=0123456789abcdef0123456789abcdef01234567 raw=000081100011223344556677");
    if s2.contains("89abcdef0123") || s2.contains("001122334455") {
        return Err(format!("hex UDID leaked: {s2}"));
    }
    // 3. MAC addresses scrubbed while Chinese text, VID:PID, and timestamps preserved
    let s3 = redact_diag_line("[16:43:02] [无线蓝牙] 已配对 iPhone AA:BB:CC:DD:EE:FF usb=05ac:12a8 hostMac=02:11:22:33:44:55");
    if s3.contains("AA:BB:CC:DD:EE:FF") || s3.contains("02:11:22:33:44:55")
        || !s3.contains("AA:BB:**:**:**:FF") || !s3.contains("05ac:12a8") || !s3.contains("[16:43:02]")
    {
        return Err(format!("MAC redaction failed: {s3}"));
    }
    // 4. PEM private key and both unquoted & quoted passphrase/psk scrubbed
    let pem_sample = format!("err: -----BEGIN EC {} {}----- MIGHAgEAMBMG...", "PRIVATE", "KEY");
    if redact_diag_line(&pem_sample) != "[REDACTED_PRIVATE_KEY]" {
        return Err("PEM private key was not redacted".to_owned());
    }
    let s5 = redact_diag_line(
        "hostapd passphrase=SuperSecret123, psk=deadbeef99 wpa psk=\"QuotedSecret456\" passphrase='Single Quoted 789' ok=true",
    );
    if s5.contains("SuperSecret123") || s5.contains("deadbeef99")
        || s5.contains("QuotedSecret456") || s5.contains("Single Quoted 789")
        || !s5.contains("ok=true")
    {
        return Err(format!("secret leaked in diag line: {s5}"));
    }
    Ok(())
}

fn selftest_shared_wifi_prefs() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("carplay-prefs-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir failed: {e}"))?;
    let pfile = dir.join("prefs.json");

    // 1. Legacy v1.0.13 user who disabled car_softap_enabled for shared Wi-Fi must migrate to shared_wifi
    std::fs::write(
        &pfile,
        r#"{"mode":"auto","car_softap_enabled":false,"wifi_ssid":"MyHotspot"}"#,
    )
    .map_err(|e| format!("write legacy prefs failed: {e}"))?;
    let mut loaded = crate::CarPlayPrefs::load(&pfile);
    if loaded.wireless_net_mode != "shared_wifi" || loaded.car_softap_enabled {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!(
            "legacy shared_wifi migration failed: mode={} softap={}",
            loaded.wireless_net_mode, loaded.car_softap_enabled
        ));
    }

    // 2. Disabling wireless (mode=wired) must preserve wireless_net_mode == shared_wifi
    loaded.mode = "wired".to_owned();
    loaded.car_softap_enabled = false;
    loaded.sanitize();
    if loaded.wireless_net_mode != "shared_wifi" {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("wired toggle lost wireless_net_mode=shared_wifi".to_owned());
    }

    // 3. Re-enabling wireless (mode=auto) with shared_wifi must keep car_softap_enabled=false
    loaded.mode = "auto".to_owned();
    loaded.sanitize();
    if loaded.wireless_net_mode != "shared_wifi" || loaded.car_softap_enabled {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!(
            "re-enabling wireless clobbered shared_wifi: mode={} softap={}",
            loaded.wireless_net_mode, loaded.car_softap_enabled
        ));
    }

    // 4. Switching back to car_ap must re-enable car_softap_enabled and redacted_for_api must scrub passphrases
    loaded.wireless_net_mode = "car_ap".to_owned();
    loaded.wifi_passphrase = "MySharedWifiSecret".to_owned();
    loaded.sanitize();
    if !loaded.car_softap_enabled {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("switching to car_ap did not set car_softap_enabled=true".to_owned());
    }
    let pub_prefs = loaded.redacted_for_api();
    if !pub_prefs.wifi_passphrase.is_empty() || !pub_prefs.car_softap_passphrase.is_empty() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("redacted_for_api leaked plaintext passphrase".to_owned());
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn selftest_bt_power_script_patching() -> Result<(), String> {
    let mcu_orig = concat!(
        "#!/bin/sh\n",
        ". /usr/local/bin/bt-common\n",
        "# comment: gpio BMP-BT-REG-ON 0;\n",
        "power_off () {\n",
        "    gpio BMP-BT-REG-ON 0;\n",
        "}\n",
        "power_wake () {\n",
        "    sv up qtcar-bluetooth\n",
        "}\n"
    );
    let mcu_patched = crate::bt_tesla::patch_bt_power_script(mcu_orig, false)
        .ok_or_else(|| "MCU bt-power-mcu patch returned None".to_owned())?;
    if !mcu_patched.contains("_PB_BT_ACT=")
        || !mcu_patched.contains("--bt-pre-off")
        || !mcu_patched.contains("--bt-post-wake")
        || !mcu_patched.contains("power_on;")
        || mcu_patched.contains("if is_bluez_bt && [ -d /sys/class/bluetooth/hci0 ]")
    {
        return Err(format!("unexpected MCU patched script: {mcu_patched}"));
    }
    // Verify the `# comment:` line was NOT patched before `power_off`
    let comment_idx = mcu_patched.find("# comment: gpio BMP-BT-REG-ON 0;").unwrap_or(usize::MAX);
    let pre_off_idx = mcu_patched.find("--bt-pre-off").unwrap_or(0);
    if pre_off_idx < comment_idx {
        return Err("patch_bt_power_script matched a commented line".to_owned());
    }

    let tcu_orig = concat!(
        "#!/bin/bash\n",
        ". /usr/local/bin/bt-common\n",
        "power_off () {\n",
        "    bttcuctl \"$STOP_REQ\" | xxd -p | event_parser\n",
        "}\n",
        "power_wake () {\n",
        "    power_on;\n",
        "    sv up qtcar-bluetooth;\n",
        "    $LOG \"sv up qtcar-bluetooth has returned\"\n",
        "}\n"
    );
    let tcu_patched = crate::bt_tesla::patch_bt_power_script(tcu_orig, true)
        .ok_or_else(|| "TCU bt-power-tcu patch returned None".to_owned())?;
    if !tcu_patched.contains("_PB_BT_ACT=")
        || !tcu_patched.contains("--bt-pre-off")
        || !tcu_patched.contains("--bt-post-wake")
        || tcu_patched.matches("power_on;").count() != 1
    {
        return Err(format!("unexpected TCU patched script: {tcu_patched}"));
    }
    Ok(())
}

fn selftest_s3_resume_detector() -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("carplay-s3-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir failed: {e}"))?;
    let s3_path = dir.join("s3_resume");
    let woke_path = dir.join("bt_woke");

    let t0 = Instant::now();
    let mut det = crate::S3ResumeDetector::new(s3_path.clone(), woke_path.clone(), 1_000);
    if det.poll_with_gap_at(1_200, t0).is_some() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("small clock drift falsely triggered S3 resume".to_owned());
    }
    let Some(r1) = det.poll_with_gap_at(6_500, t0 + Duration::from_secs(1)) else {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("5.3s CLOCK_BOOTTIME jump did not trigger S3 resume".to_owned());
    };
    if !r1.contains("S3") {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("unexpected clock jump reason: {r1}"));
    }
    // Multi-wave signals within 25s debounce window (PlaidBox fast/net/modem + bt_woke) MUST coalesce
    std::fs::write(&s3_path, "1798500001\n").map_err(|e| format!("write s3_resume failed: {e}"))?;
    if det.poll_with_gap_at(6_500, t0 + Duration::from_secs(7)).is_some() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("follow-up s3_resume wave within 25s was not debounced".to_owned());
    }
    std::fs::write(&woke_path, "1798500002\n").map_err(|e| format!("write bt_woke failed: {e}"))?;
    if det.poll_with_gap_at(6_500, t0 + Duration::from_secs(17)).is_some() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("follow-up bt_woke wave within 25s was not debounced".to_owned());
    }
    // A genuine subsequent wake after >25s MUST trigger again
    std::fs::write(&s3_path, "1798500099\n").map_err(|e| format!("write s3_resume 2 failed: {e}"))?;
    if det.poll_with_gap_at(6_500, t0 + Duration::from_secs(30)).is_none() {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("new s3_resume after debounce window did not trigger".to_owned());
    }

    let wifi_pw_redacted = crate::redact_diag_line(
        r#"cfg wifi_passphrase=TopSecretWifi99, psk=abc12345 {"car_softap_passphrase": "SoftApSecret88", "wifi_passphrase":"JsonWifi77"}"#,
    );
    if wifi_pw_redacted.contains("TopSecretWifi99")
        || wifi_pw_redacted.contains("abc12345")
        || wifi_pw_redacted.contains("SoftApSecret88")
        || wifi_pw_redacted.contains("JsonWifi77")
    {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("wifi/softap passphrase not redacted: {wifi_pw_redacted}"));
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

fn selftest_known_phones_and_bt_guards() -> Result<(), String> {
    use crate::bt_tesla::{
        BtSharedRuntime, KnownPhonesStore, mgmt_set_dev_class_cmd, normalize_bt_mac,
        parse_mgmt_set_dev_class_event,
    };

    if mgmt_set_dev_class_cmd(0) != [0x0e, 0x00, 0x00, 0x00, 0x02, 0x00, 0x04, 0x20] {
        return Err("MGMT_OP_SET_DEV_CLASS Car Audio payload mismatch".to_owned());
    }
    if parse_mgmt_set_dev_class_event(&[0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0e, 0x00, 0x00]) != Some(true) {
        return Err("CMD_COMPLETE status=0 should parse as Some(true)".to_owned());
    }
    if parse_mgmt_set_dev_class_event(&[0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0e, 0x00, 0x0c]) != Some(false) {
        return Err("CMD_COMPLETE non-zero status should parse as Some(false)".to_owned());
    }
    if parse_mgmt_set_dev_class_event(&[0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x0e, 0x00, 0x0b]) != Some(false) {
        return Err("CMD_STATUS (0x0002) should parse as Some(false)".to_owned());
    }
    if parse_mgmt_set_dev_class_event(&[0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x05, 0x00, 0x00]).is_some() {
        return Err("unrelated MGMT opcode should be ignored".to_owned());
    }

    let norm = normalize_bt_mac("aa:bb:cc:11:22:33").map_err(|e| format!("valid mac rejected: {e}"))?;
    if norm != "AA:BB:CC:11:22:33" {
        return Err(format!("unexpected normalized mac: {norm}"));
    }
    if normalize_bt_mac("00:00:00:00:00:00").is_ok() {
        return Err("all-zero mac should be rejected".to_owned());
    }
    if normalize_bt_mac("../../etc/passwd").is_ok()
        || normalize_bt_mac("AA:BB:CC:DD:EE").is_ok()
        || normalize_bt_mac("+1:+2:+3:+4:+5:+6").is_ok()
    {
        return Err("malformed mac should be rejected".to_owned());
    }

    if !crate::is_allowed_local_origin("http://127.0.0.1:49508")
        || !crate::is_allowed_local_origin("http://localhost:49508")
        || !crate::is_allowed_local_origin("http://[::1]:49508")
        || crate::is_allowed_local_origin("null")
        || crate::is_allowed_local_origin("https://evil.example")
        || crate::is_allowed_local_origin("http://127.0.0.1.evil.example")
        || crate::is_allowed_local_origin("http://127.0.0.1@evil.example")
        || crate::is_allowed_local_origin("http://127.0.0.1:abc")
        || crate::is_allowed_local_origin("http://127.0.0.1:49508/extra")
    {
        return Err("local origin validator mismatch".to_owned());
    }

    let dir = std::env::temp_dir().join(format!(
        "carplay_known_phones_test_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir failed: {e}"))?;
    let store_path = dir.join("known_phones.json");

    {
        let store = KnownPhonesStore::load(store_path.clone());
        store.upsert("aa:bb:cc:dd:ee:01", "Alice iPhone", true);
        store.upsert("AA:BB:CC:DD:EE:02", "Bob iPhone", false);
        store.upsert("aa:bb:cc:dd:ee:01", "Alice iPhone 16 Pro", false);
        let list = store.list();
        let alice = list
            .iter()
            .find(|r| r.address == "AA:BB:CC:DD:EE:01")
            .ok_or_else(|| "Alice missing after upsert".to_owned())?;
        if alice.name != "Alice iPhone 16 Pro" || !alice.iap2 {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(format!("Alice record corrupted: {alice:?}"));
        }
        // Flash-wear guard: identical upsert within 1 hour must NOT rewrite file on disk
        let sentinel = std::fs::read(&store_path).map_err(|e| format!("read known_phones failed: {e}"))?;
        std::fs::write(&store_path, b"NO_REWRITE_SENTINEL").map_err(|e| format!("write sentinel failed: {e}"))?;
        store.upsert("aa:bb:cc:dd:ee:01", "Alice iPhone 16 Pro", true);
        let after_noop = std::fs::read(&store_path).map_err(|e| format!("read sentinel failed: {e}"))?;
        if after_noop != b"NO_REWRITE_SENTINEL" {
            let _ = std::fs::remove_dir_all(&dir);
            return Err("identical upsert unnecessarily rewrote known_phones.json (eMMC flash wear)".to_owned());
        }
        std::fs::write(&store_path, &sentinel).map_err(|e| format!("restore known_phones failed: {e}"))?;
    }

    // Reload from disk and verify persistence + forget
    {
        let reloaded = KnownPhonesStore::load(store_path.clone());
        if reloaded.name_for("aa:bb:cc:dd:ee:01").as_deref() != Some("Alice iPhone 16 Pro") {
            let _ = std::fs::remove_dir_all(&dir);
            return Err("reloaded store missing persisted Alice name".to_owned());
        }
        if !reloaded.remove("AA:BB:CC:DD:EE:01") {
            let _ = std::fs::remove_dir_all(&dir);
            return Err("remove Alice returned false".to_owned());
        }
    }
    {
        let reloaded2 = KnownPhonesStore::load(store_path.clone());
        if reloaded2.name_for("AA:BB:CC:DD:EE:01").is_some()
            || reloaded2.name_for("AA:BB:CC:DD:EE:02").as_deref() != Some("Bob iPhone")
        {
            let _ = std::fs::remove_dir_all(&dir);
            return Err("post-forget persistence mismatch".to_owned());
        }
    }

    // Verify 45s disconnect hold and 1.2s fresh-pair inbound grace windows
    let rt = BtSharedRuntime::new(store_path);
    let t0 = Instant::now();
    rt.mark_disconnect_hold_at("aa:bb:cc:dd:ee:02", t0);
    if !rt.is_disconnect_held_at("AA:BB:CC:DD:EE:02", t0 + Duration::from_secs(44)) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("disconnect hold expired before 45s".to_owned());
    }
    if rt.is_disconnect_held_at("AA:BB:CC:DD:EE:02", t0 + Duration::from_secs(46)) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("disconnect hold did not expire after 45s".to_owned());
    }

    rt.mark_fresh_paired_at("aa:bb:cc:dd:ee:03", t0);
    if !rt.is_fresh_pair_grace_active_at("AA:BB:CC:DD:EE:03", t0 + Duration::from_millis(500)) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("fresh-pair inbound grace expired too early".to_owned());
    }
    if rt.is_fresh_pair_grace_active_at("AA:BB:CC:DD:EE:03", t0 + Duration::from_millis(1_300)) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("fresh-pair inbound grace did not expire after 1.2s".to_owned());
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// Runs the CLI `--self-test` verifying Wired (`NcmNetStack`), Wireless (`OsNetStack`),
/// kernel-bypass `RawPacketMdns` under port 5353 `EADDRINUSE` conflict, corrupt pairrecord
/// self-heal, wired-priority phase arbitration, media sink reset, diag redaction,
/// shared Wi-Fi prefs, S3 Bluetooth hooks, paired-phone guards, and `1.0.21` version invariants.
pub fn run_cli_selftest() -> Result<String, String> {
    if VERSION != "1.0.21" {
        return Err(format!("expected carplay-d VERSION 1.0.21, got {VERSION}"));
    }
    selftest_diag_redaction().map_err(|e| format!("diag redaction selftest failed: {e}"))?;
    selftest_pair_records().map_err(|e| format!("pairrecord selftest failed: {e}"))?;
    selftest_phase_arbiter().map_err(|e| format!("phase arbiter selftest failed: {e}"))?;
    selftest_media_sink_reset().map_err(|e| format!("media sink reset selftest failed: {e}"))?;
    selftest_shared_wifi_prefs().map_err(|e| format!("shared wifi prefs selftest failed: {e}"))?;
    selftest_bt_power_script_patching().map_err(|e| format!("bt-power patch selftest failed: {e}"))?;
    selftest_s3_resume_detector().map_err(|e| format!("s3 resume detector selftest failed: {e}"))?;
    selftest_known_phones_and_bt_guards().map_err(|e| format!("known phones/bt guards selftest failed: {e}"))?;
    let wired_frames = run_single_loopback(true).map_err(|e| format!("wired loopback failed: {e}"))?;
    let wireless_frames = run_single_loopback(false).map_err(|e| format!("wireless loopback failed: {e}"))?;
    crate::media_ws::selftest_audio_pipeline().map_err(|e| format!("audio pipeline selftest failed: {e}"))?;
    crate::mdns_tesla::run_mdns_conflict_selftest().map_err(|e| format!("raw mdns conflict selftest failed: {e}"))?;
    crate::car_ap::selftest_dhcp_packet().map_err(|e| format!("routerless dhcp selftest failed: {e}"))?;
    Ok(format!(
        "CARPLAY_SELFTEST_OK ver={VERSION} wired=pass({wired_frames}f) wireless=pass({wireless_frames}f) pairrecord=selfheal arbiter=wired-prio media=gen-reset audio=aac+lpcm mdns5353=pass dhcp=routerless sharedwifi=pass s3bt=pass btphones=pass mfi=ecdsa-p256 hid=2finger"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_1_0_21() {
        assert_eq!(VERSION, "1.0.21");
    }

    #[test]
    fn known_phones_store_persist_merge_and_forget() {
        assert_eq!(selftest_known_phones_and_bt_guards(), Ok(()));
    }

    #[test]
    fn pair_records_corrupt_self_heal_and_migration() {
        assert_eq!(selftest_pair_records(), Ok(()));
    }

    #[test]
    fn wired_priority_phase_arbitration() {
        assert_eq!(selftest_phase_arbiter(), Ok(()));
    }

    #[test]
    fn media_sink_clears_stale_param_sets_and_orphan_deltas() {
        assert_eq!(selftest_media_sink_reset(), Ok(()));
    }

    #[test]
    fn diag_redaction_scrubs_udid_mac_pem_and_psk_preserving_timestamps_and_vidpid() {
        assert_eq!(selftest_diag_redaction(), Ok(()));
    }

    #[test]
    fn shared_wifi_prefs_migration_and_toggle_preservation() {
        assert_eq!(selftest_shared_wifi_prefs(), Ok(()));
    }

    #[test]
    fn bt_power_mcu_and_tcu_script_patching() {
        assert_eq!(selftest_bt_power_script_patching(), Ok(()));
    }

    #[test]
    fn s3_resume_detector_and_wifi_passphrase_redaction() {
        assert_eq!(selftest_s3_resume_detector(), Ok(()));
    }
}

/// Live UI `[自检模式]` runner: runs a real AirPlay ChaCha20 FakePhone session streaming real H.264
/// frames into the daemon's live `WebCodecsMediaSink` so the Tesla Chromium screen decodes live frames.
pub struct LiveSelfTest {
    running: Arc<AtomicBool>,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl LiveSelfTest {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            running: Arc::new(AtomicBool::new(false)),
            handle: Mutex::new(None),
        })
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        if let Some(h) = self.handle.lock().take() {
            let _ = h.join();
        }
    }

    pub fn start(
        &self,
        sink: Arc<WebCodecsMediaSink>,
        active_link: Arc<parking_lot::RwLock<Option<Arc<dyn PhoneLink>>>>,
        on_log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<(), String> {
        self.stop();
        self.running.store(true, Ordering::Release);
        let running = self.running.clone();
        let h = std::thread::Builder::new()
            .name("carplay-live-selftest".to_owned())
            .spawn(move || {
                on_log("[自检模式] 正在生成临时 P-256 MFi 证书并启动 AirPlay ChaCha20 加密回路...".to_owned());
                let Ok(mfi) = generate_ephemeral_mfi() else {
                    on_log("[自检模式] 生成临时 MFi 证书失败".to_owned());
                    running.store(false, Ordering::Release);
                    return;
                };
                let identity = AirPlayIdentity::generate(&OsRandom);
                let pairings = Arc::new(PairingStore::new(None));
                let sink_kf = sink.clone();
                let link_slot = active_link.clone();
                let links = Arc::new(CarPlayLinks::new(
                    Arc::new(move |_| sink_kf.request_keyframe()),
                    Arc::new(move |lnk| {
                        *link_slot.write() = lnk;
                    }),
                ));
                let sess_listener = Arc::new(TestListener {
                    links: links.clone(),
                    active: AtomicUsize::new(0),
                });
                let heard = links.clone();
                let media = reporting_feedback(
                    CarPlayMediaEngine::new(sink.clone() as Arc<dyn MediaSink>, true),
                    Arc::new(move |s| heard.heard(s)),
                );
                let cfg = SessionConfig {
                    device_name: "PlaidBox SelfTest".to_owned(),
                    car_label: "Tesla".to_owned(),
                    car_icons: Vec::new(),
                    screen: ScreenSpec {
                        width: 1280,
                        height: 720,
                        fps: 60,
                        physical_mm: (240, 135),
                        safe: Insets::default(),
                        rounded_corners: false,
                        dock: Dock::Auto,
                        touch: TouchMode::Swipe,
                        draw_outside_safe: true,
                    },
                    cluster: None,
                    identity: identity.clone(),
                    pairings: pairings.clone(),
                    wifi: None,
                    iphone_bluetooth_address: None,
                    hevc: false,
                    microphone: true,
                    buffered_music: true,
                    speech_without_8_and_16_khz: false,
                    right_hand_drive: false,
                    join_timeout_millis: 15_000,
                };
                let Ok(air_play) = CarPlayConfig::air_play(&cfg) else {
                    running.store(false, Ordering::Release);
                    return;
                };
                let os = OsNetStack::shared();
                let bind = ScopedAddress::unscoped(IpAddr::V4(Ipv4Addr::LOCALHOST));
                let listener = AirPlayListener::new(
                    os.clone(),
                    vec![bind],
                    0,
                    build_session_factory(
                        os.clone(),
                        air_play,
                        identity.clone(),
                        pairings,
                        mfi.authenticator,
                        sess_listener,
                        media,
                    ),
                    Arc::new(|_| {}),
                );
                let Ok(port) = listener.start() else {
                    running.store(false, Ordering::Release);
                    return;
                };
                let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                let phone_id = AirPlayIdentity::generate(&OsRandom);
                let Ok(mut phone) = FakePhone::connect_with_identity(os, None, remote, phone_id, Arc::new(OsRandom)) else {
                    listener.close();
                    running.store(false, Ordering::Release);
                    return;
                };
                if phone.info().is_err()
                    || phone.pair_setup().and_then(|a| phone.pair_verify(&a)).is_err()
                    || phone.auth_setup().is_err()
                {
                    listener.close();
                    running.store(false, Ordering::Release);
                    return;
                }
                let Ok(setup) = phone.setup_session(false, &[]) else {
                    listener.close();
                    running.store(false, Ordering::Release);
                    return;
                };
                let _ = phone.connect_events(setup.event_port);
                let _ = phone.record();
                let Ok(mut screen) = phone.setup_screen(1) else {
                    listener.close();
                    running.store(false, Ordering::Release);
                    return;
                };
                let _ = screen.send_config(AVCC);
                let lp_frames: Vec<Vec<u8>> = FRAMES.iter().map(|f| length_prefixed(f)).collect();
                on_log("[自检模式] AirPlay SRP-6a + MFiSAP 握手成功，正在推流真实 ChaCha20 H.264 帧至 WebCodecs".to_owned());

                let mut idx = 0usize;
                let started = Instant::now();
                while running.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(60) {
                    if screen.send_frame(ntp_now(), &lp_frames[idx % lp_frames.len()]).is_err() {
                        break;
                    }
                    idx += 1;
                    // Drain HID events from browser touch
                    let _ = phone.recv_event(Duration::from_millis(5));
                    std::thread::sleep(Duration::from_millis(45));
                }
                let _ = phone.teardown_streams(&[110]);
                drop(screen);
                let _ = phone.teardown();
                listener.close();
                *active_link.write() = None;
                sink.clear_stream();
                on_log("[自检模式] 加密协议回路自检已结束".to_owned());
                running.store(false, Ordering::Release);
            })
            .map_err(|e| format!("spawn selftest: {e}"))?;
        *self.handle.lock() = Some(h);
        Ok(())
    }
}
