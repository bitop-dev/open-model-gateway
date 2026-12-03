use super::*;
use crate::{
    inference::{
        EngineLimits,
        repository::{ExecutionFinish, ExecutionStart, InferenceRepository, Outcome},
        types::{Capabilities, ChatRequest, ProviderOutput},
    },
    providers::ProviderRegistry,
};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

// ------------------------------------------------------------- fixtures ----

use super::tests_support::wav;
/// MPEG-1 Layer III, 128 kbps, 44.1 kHz frames (417 bytes, no padding).
fn mp3(frames: usize) -> Vec<u8> {
    let mut b = Vec::new();
    for _ in 0..frames {
        let mut f = vec![0u8; 417];
        f[..4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
        b.extend_from_slice(&f);
    }
    b
}
fn flac(rate: u64, total: u64) -> Vec<u8> {
    let mut b = b"fLaC".to_vec();
    b.extend_from_slice(&[0x80, 0, 0, 34]);
    let mut info = [0u8; 34];
    let packed = (rate << 44) | (1 << 41) | (15 << 36) | total;
    info[10..18].copy_from_slice(&packed.to_be_bytes());
    b.extend_from_slice(&info);
    b.extend_from_slice(&[0xFF, 0xF8, 0, 0]);
    b
}
fn ogg_page(flags: u8, granule: u64, serial: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 255);
    let mut p = b"OggS".to_vec();
    p.push(0);
    p.push(flags);
    p.extend_from_slice(&granule.to_le_bytes());
    p.extend_from_slice(&serial.to_le_bytes());
    p.extend_from_slice(&seq.to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    p.push(1);
    p.push(payload.len() as u8);
    p.extend_from_slice(payload);
    let crc = duration::ogg_crc(&p);
    p[22..26].copy_from_slice(&crc.to_le_bytes());
    p
}
fn opus(granule: u64, preskip: u16) -> Vec<u8> {
    let mut head = b"OpusHead\x01\x01".to_vec();
    head.extend_from_slice(&preskip.to_le_bytes());
    head.extend_from_slice(&48_000u32.to_le_bytes());
    head.extend_from_slice(&[0, 0, 0]);
    [
        ogg_page(0x02, 0, 7, 0, &head),
        ogg_page(0, 0, 7, 1, b"OpusTags\0\0\0\0\0\0\0\0"),
        ogg_page(0x04, granule, 7, 2, &[0xFC; 20]),
    ]
    .concat()
}

#[test]
fn duration_wav_counts_every_pcm_byte() {
    assert_eq!(duration::measure(AudioFormat::Wav, &wav(850)), Some(850));
    assert_eq!(duration::measure(AudioFormat::Wav, &wav(1)), Some(1));
    // Understated data size: trailing bytes still count (upper bound).
    let mut lying = wav(1000);
    let at = lying.len() - 32_000 - 4;
    lying[at..at + 4].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(duration::measure(AudioFormat::Wav, &lying), Some(1000));
    // Inconsistent byte rate, compressed tag, or no fmt chunk: unknown.
    let mut bad_rate = wav(500);
    bad_rate[28..32].copy_from_slice(&1u32.to_le_bytes());
    let mut adpcm = wav(500);
    adpcm[20..22].copy_from_slice(&2u16.to_le_bytes());
    for bad in [bad_rate, adpcm, wav(500)[..36].to_vec(), b"RIFF".to_vec()] {
        assert_eq!(duration::measure(AudioFormat::Wav, &bad), None);
    }
}

fn ape_block(version: u32, size: u32, items: u32, flags: u32, reserved: [u8; 8]) -> Vec<u8> {
    let mut b = b"APETAGEX".to_vec();
    b.extend_from_slice(&version.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&items.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&reserved);
    assert_eq!(b.len(), 32);
    b
}
fn ape_item(flags: u32, key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&(value.len() as u32).to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(key);
    b.push(0);
    b.extend_from_slice(value);
    b
}
fn ape_tag(version: u32, has_header: bool, read_only: bool, entries: &[Vec<u8>]) -> Vec<u8> {
    let items: Vec<u8> = entries.concat();
    let size = (items.len() + 32) as u32;
    let count = entries.len() as u32;
    let footer_flags = if has_header { 0x8000_0000 } else { 0 } | u32::from(read_only);
    let mut out = Vec::new();
    if has_header {
        out.extend_from_slice(&ape_block(
            version,
            size,
            count,
            footer_flags | 0x2000_0000,
            [0; 8],
        ));
    }
    out.extend_from_slice(&items);
    out.extend_from_slice(&ape_block(version, size, count, footer_flags, [0; 8]));
    out
}

#[test]
fn duration_mp3_walks_all_frames() {
    // 38 frames × 1152 / 44100 = 0.99265 s → 993 ms.
    assert_eq!(duration::measure(AudioFormat::Mp3, &mp3(38)), Some(993));
    let mut tagged = b"ID3\x04\0\0\0\0\0\x05hello".to_vec();
    tagged.extend_from_slice(&mp3(38));
    tagged.extend_from_slice(&[0; 7]);
    let mut v1 = b"TAG".to_vec();
    v1.resize(128, b' ');
    tagged.extend_from_slice(&v1);
    assert_eq!(duration::measure(AudioFormat::Mp3, &tagged), Some(993));
    // Junk between frames could hide frames: unknown.
    let mut junk = mp3(10);
    junk.extend_from_slice(b"junk");
    junk.extend_from_slice(&mp3(10));
    assert_eq!(duration::measure(AudioFormat::Mp3, &junk), None);
    // A truncated final frame still counts.
    assert_eq!(
        duration::measure(AudioFormat::Mp3, &mp3(2)[..500]),
        Some(53)
    );
    assert_eq!(duration::measure(AudioFormat::Mp3, b"ID3"), None);
}

#[test]
fn duration_mp3_accepts_valid_ape_tags() {
    let entries = [
        ape_item(0, b"Title", b"Quarterly Call"),
        ape_item(1, b"Artist", b"Example"),
        ape_item(4, b"WebLink", b"https://example.invalid/audio"),
    ];
    // APEv2 without header.
    let mut no_header = mp3(38);
    no_header.extend_from_slice(&ape_tag(2000, false, false, &entries));
    assert_eq!(duration::measure(AudioFormat::Mp3, &no_header), Some(993));
    // APEv2 with matching header and read-only tag flag.
    let mut with_header = mp3(38);
    with_header.extend_from_slice(&ape_tag(2000, true, true, &entries));
    assert_eq!(duration::measure(AudioFormat::Mp3, &with_header), Some(993));
    // APEv2 with ID3v2 prefix, zero padding, and trailing ID3v1 tag.
    let mut combined = b"ID3\x04\0\0\0\0\0\x05hello".to_vec();
    combined.extend_from_slice(&mp3(38));
    combined.extend_from_slice(&[0; 5]);
    combined.extend_from_slice(&ape_tag(2000, true, false, &entries));
    let mut v1 = b"TAG".to_vec();
    v1.resize(128, b' ');
    combined.extend_from_slice(&v1);
    assert_eq!(duration::measure(AudioFormat::Mp3, &combined), Some(993));
    // Empty APEv2 tags (both without and with header).
    for has_header in [false, true] {
        let mut empty = mp3(38);
        empty.extend_from_slice(&ape_tag(2000, has_header, false, &[]));
        assert_eq!(duration::measure(AudioFormat::Mp3, &empty), Some(993));
    }
    // Valid APEv1 tag (no header, zero flags).
    let mut ape_v1 = mp3(38);
    ape_v1.extend_from_slice(&ape_tag(
        1000,
        false,
        false,
        &[ape_item(0, b"Title", b"Legacy")],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &ape_v1), Some(993));
}

#[test]
fn duration_mp3_rejects_forged_and_malformed_ape_tags() {
    let valid_entry = ape_item(0, b"Title", b"ok");
    // Forged footer attempting to hide 162 frames behind an unvalidated size.
    let hidden_bytes = (162 * 417 + 32) as u32;
    let mut forged = mp3(200);
    forged.extend_from_slice(&ape_block(2000, hidden_bytes, 0, 0, [0; 8]));
    assert_eq!(duration::measure(AudioFormat::Mp3, &forged), None);
    let forged_req = transcription(forged, AudioFormat::Mp3);
    assert_eq!(forged_req.duration_ms, None);
    assert_eq!(
        forged_req.admission().unit_ceilings.input_audio_seconds_ms,
        None
    );

    // Forged footer with non-zero item count over raw MP3 frames.
    let mut forged_items = mp3(200);
    forged_items.extend_from_slice(&ape_block(2000, hidden_bytes, 1, 0, [0; 8]));
    assert_eq!(duration::measure(AudioFormat::Mp3, &forged_items), None);

    // Structurally valid APEv2 tag smuggling genuine MPEG audio frames inside a
    // binary item (or non-UTF-8 text item) must return None so stream-sync
    // decoders cannot decode hidden audio beyond the measured hold.
    let hidden_audio = mp3(100);
    for flags in [0u32, 2u32] {
        let mut smuggled = mp3(38);
        smuggled.extend_from_slice(&ape_tag(
            2000,
            true,
            false,
            &[ape_item(flags, b"Cover Art (Front)", &hidden_audio)],
        ));
        assert_eq!(
            duration::measure(AudioFormat::Mp3, &smuggled),
            None,
            "smuggled MPEG frames inside APE item (flags={flags}) must be rejected"
        );
    }
    // Any binary APE item (even without MPEG sync bytes) is rejected.
    let mut binary_item = mp3(38);
    binary_item.extend_from_slice(&ape_tag(
        2000,
        false,
        false,
        &[ape_item(2, b"Cover Art (Front)", b"cover.jpg\0\x89PNG\r\n")],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &binary_item), None);
    // An APE tag exceeding the 64 KiB cap (even pure ASCII text) is rejected.
    let big_text = vec![b'a'; 65 * 1024];
    let mut oversized_ape = mp3(38);
    oversized_ape.extend_from_slice(&ape_tag(
        2000,
        false,
        false,
        &[ape_item(0, b"Comment", &big_text)],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &oversized_ape), None);
    // An APE tag whose numeric length field encodes an MPEG sync pattern (0xFF 0xE0)
    // is rejected so stream-sync decoders cannot resync on tag metadata bytes.
    let sync_len_text = vec![b'a'; 57_599]; // 0x0000E0FF LE -> bytes FF E0 00 00
    let mut sync_in_len = mp3(38);
    sync_in_len.extend_from_slice(&ape_tag(
        2000,
        false,
        false,
        &[ape_item(0, b"Comment", &sync_len_text)],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &sync_in_len), None);

    // ID3v2 parser differentials vs FFmpeg: 0xFF version/revision and non-v2.4
    // footer flags must not skip hidden MPEG frames.
    let hidden = mp3(100);
    let synchsafe = |n: usize| -> [u8; 4] {
        [
            ((n >> 21) & 0x7F) as u8,
            ((n >> 14) & 0x7F) as u8,
            ((n >> 7) & 0x7F) as u8,
            (n & 0x7F) as u8,
        ]
    };
    let mut bad_id3_ver = b"ID3\xff\x00\x00".to_vec();
    bad_id3_ver.extend_from_slice(&synchsafe(hidden.len()));
    bad_id3_ver.extend_from_slice(&hidden);
    bad_id3_ver.extend_from_slice(&mp3(38));
    assert_eq!(duration::measure(AudioFormat::Mp3, &bad_id3_ver), None);

    let mut bad_id3_v3_footer = b"ID3\x03\x00\x10\x00\x00\x00\x00".to_vec();
    bad_id3_v3_footer.extend_from_slice(&[b'x'; 10]);
    bad_id3_v3_footer.extend_from_slice(b"ID3\x04\x00\x00");
    bad_id3_v3_footer.extend_from_slice(&synchsafe(hidden.len()));
    bad_id3_v3_footer.extend_from_slice(&hidden);
    bad_id3_v3_footer.extend_from_slice(&mp3(38));
    assert_eq!(
        duration::measure(AudioFormat::Mp3, &bad_id3_v3_footer),
        None
    );

    // ID3v2.4 leading tag with footer + malformed extended header (0x50),
    // v2.4 extended header (0x40), v2.2 compression (0x40), and reserved bits
    // must fail closed to unknown duration.
    let mut bad_id3_v4_ext_footer = b"ID3\x04\x00\x50\x00\x00\x00\x04\x00\x00\x00\x00".to_vec();
    bad_id3_v4_ext_footer.extend_from_slice(b"3DI\x04\x00\x50\x00\x00\x00\x04");
    bad_id3_v4_ext_footer.extend_from_slice(b"ID3\x04\x00\x00");
    bad_id3_v4_ext_footer.extend_from_slice(&synchsafe(hidden.len()));
    bad_id3_v4_ext_footer.extend_from_slice(&hidden);
    bad_id3_v4_ext_footer.extend_from_slice(&mp3(38));
    assert_eq!(
        duration::measure(AudioFormat::Mp3, &bad_id3_v4_ext_footer),
        None
    );

    for bad_header in [
        *b"ID3\x04\x00\x40\x00\x00\x00\x00",
        *b"ID3\x04\x00\x10\x00\x00\x00\x00",
        *b"ID3\x04\x00\x01\x00\x00\x00\x00",
        *b"ID3\x03\x00\x40\x00\x00\x00\x00",
        *b"ID3\x02\x00\x40\x00\x00\x00\x00",
        *b"ID3\x02\x00\x20\x00\x00\x00\x00",
    ] {
        let mut payload = bad_header.to_vec();
        payload.extend_from_slice(&mp3(38));
        assert_eq!(duration::measure(AudioFormat::Mp3, &payload), None);
    }

    // Trailing ID3v1 TAG containing MPEG sync bytes must fail closed.
    let mut id3v1_with_sync = mp3(38);
    let mut dirty_tag = [0u8; 128];
    dirty_tag[..3].copy_from_slice(b"TAG");
    dirty_tag[3..7].copy_from_slice(&[0xFF, 0xFB, 0x90, 0x00]);
    id3v1_with_sync.extend_from_slice(&dirty_tag);
    assert_eq!(duration::measure(AudioFormat::Mp3, &id3v1_with_sync), None);

    // Bad version values.
    for version in [0, 999, 1001, 1999, 2001, 3000, u32::MAX] {
        let mut bad = mp3(38);
        bad.extend_from_slice(&ape_block(version, 32, 0, 0, [0; 8]));
        assert_eq!(
            duration::measure(AudioFormat::Mp3, &bad),
            None,
            "version {version}"
        );
    }

    // Invalid footer flags: IS_HEADER (bit 29), NO_FOOTER (bit 30), reserved bits,
    // item-type bits on footer, or non-zero flags on APEv1.
    for (version, flags) in [
        (2000, 0x2000_0000),
        (2000, 0xA000_0000),
        (2000, 0x4000_0000),
        (2000, 0x0000_0002),
        (2000, 0x0000_0006),
        (2000, 0x0000_0008),
        (2000, 0x1000_0000),
        (1000, 0x0000_0001),
        (1000, 0x8000_0000),
    ] {
        let mut bad = mp3(38);
        bad.extend_from_slice(&ape_block(version, 32, 0, flags, [0; 8]));
        assert_eq!(
            duration::measure(AudioFormat::Mp3, &bad),
            None,
            "version {version} flags {flags:#x}"
        );
    }

    // Non-zero reserved footer bytes.
    let mut bad_reserved = mp3(38);
    bad_reserved.extend_from_slice(&ape_block(2000, 32, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]));
    assert_eq!(duration::measure(AudioFormat::Mp3, &bad_reserved), None);

    // Size smaller than footer (32) or exceeding the audio stream.
    for size in [0, 1, 31, (mp3(38).len() + 33) as u32, u32::MAX] {
        let mut bad = mp3(38);
        bad.extend_from_slice(&ape_block(2000, size, 0, 0, [0; 8]));
        assert_eq!(
            duration::measure(AudioFormat::Mp3, &bad),
            None,
            "size {size}"
        );
    }

    // Item count above the decoder cap (65_536) is rejected even with valid entries.
    let tiny_item = ape_item(0, b"AB", b"");
    let mut excess_items = mp3(38);
    let excess_count = 65_537u32;
    for _ in 0..excess_count {
        excess_items.extend_from_slice(&tiny_item);
    }
    excess_items.extend_from_slice(&ape_block(
        2000,
        excess_count * tiny_item.len() as u32 + 32,
        excess_count,
        0,
        [0; 8],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &excess_items), None);

    // Header bit (31) set without a matching header preamble.
    let mut missing_header = mp3(38);
    missing_header.extend_from_slice(&valid_entry);
    missing_header.extend_from_slice(&ape_block(
        2000,
        (valid_entry.len() + 32) as u32,
        1,
        0x8000_0000,
        [0; 8],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &missing_header), None);

    // Mismatched header fields when header bit is set.
    let base_size = (valid_entry.len() + 32) as u32;
    let footer = ape_block(2000, base_size, 1, 0x8000_0000, [0; 8]);
    for bad_header in [
        ape_block(1000, base_size, 1, 0xA000_0000, [0; 8]),
        ape_block(2000, base_size + 1, 1, 0xA000_0000, [0; 8]),
        ape_block(2000, base_size, 2, 0xA000_0000, [0; 8]),
        ape_block(2000, base_size, 1, 0x8000_0000, [0; 8]),
        ape_block(2000, base_size, 1, 0xA000_0001, [0; 8]),
        ape_block(2000, base_size, 1, 0xA000_0000, [1, 0, 0, 0, 0, 0, 0, 0]),
    ] {
        let mut bad = mp3(38);
        bad.extend_from_slice(&bad_header);
        bad.extend_from_slice(&valid_entry);
        bad.extend_from_slice(&footer);
        assert_eq!(duration::measure(AudioFormat::Mp3, &bad), None);
    }

    // Corrupted item tables: slack bytes, excess item count, truncated value,
    // invalid item flags, missing NUL, bad key lengths, non-ASCII/control keys,
    // and spec-forbidden keys.
    let mut trailing_slack = mp3(38);
    trailing_slack.extend_from_slice(&valid_entry);
    trailing_slack.push(0);
    trailing_slack.extend_from_slice(&ape_block(2000, base_size + 1, 1, 0, [0; 8]));
    assert_eq!(duration::measure(AudioFormat::Mp3, &trailing_slack), None);

    let mut too_many_items = mp3(38);
    too_many_items.extend_from_slice(&valid_entry);
    too_many_items.extend_from_slice(&ape_block(2000, base_size, 2, 0, [0; 8]));
    assert_eq!(duration::measure(AudioFormat::Mp3, &too_many_items), None);

    let mut truncated_val = valid_entry.clone();
    truncated_val[..4].copy_from_slice(&99u32.to_le_bytes());
    let mut bad_val_len = mp3(38);
    bad_val_len.extend_from_slice(&truncated_val);
    bad_val_len.extend_from_slice(&ape_block(2000, base_size, 1, 0, [0; 8]));
    assert_eq!(duration::measure(AudioFormat::Mp3, &bad_val_len), None);

    let mut missing_nul = Vec::new();
    missing_nul.extend_from_slice(&0u32.to_le_bytes());
    missing_nul.extend_from_slice(&0u32.to_le_bytes());
    missing_nul.extend_from_slice(b"NoTerminator");
    let mut bad_nul = mp3(38);
    bad_nul.extend_from_slice(&missing_nul);
    bad_nul.extend_from_slice(&ape_block(
        2000,
        (missing_nul.len() + 32) as u32,
        1,
        0,
        [0; 8],
    ));
    assert_eq!(duration::measure(AudioFormat::Mp3, &bad_nul), None);

    let long_key = vec![b'A'; 256];
    let bad_items: Vec<(u32, Vec<u8>)> = vec![
        (2000, ape_item(0x0000_0006, b"Title", b"v")),
        (2000, ape_item(0x0000_0008, b"Title", b"v")),
        (2000, ape_item(0x8000_0000, b"Title", b"v")),
        (1000, ape_item(0x0000_0001, b"Title", b"v")),
        (2000, ape_item(0, b"", b"v")),
        (2000, ape_item(0, b"A", b"v")),
        (2000, ape_item(0, &long_key, b"v")),
        (2000, ape_item(0, b"Bad\x1FKey", b"v")),
        (2000, ape_item(0, b"Bad\x7FKey", b"v")),
        (2000, ape_item(0, b"Bad\x80Key", b"v")),
        (2000, ape_item(0, b"ID3", b"v")),
        (2000, ape_item(0, b"TAG", b"v")),
        (2000, ape_item(0, b"OggS", b"v")),
        (2000, ape_item(0, b"MP+", b"v")),
    ];
    for (version, entry) in bad_items {
        let mut bad = mp3(38);
        bad.extend_from_slice(&entry);
        bad.extend_from_slice(&ape_block(version, (entry.len() + 32) as u32, 1, 0, [0; 8]));
        assert_eq!(duration::measure(AudioFormat::Mp3, &bad), None);
    }
}

#[test]
fn duration_flac_and_ogg_and_unmeasured_containers() {
    assert_eq!(
        duration::measure(AudioFormat::Flac, &flac(44_100, 88_200)),
        Some(2000)
    );
    assert_eq!(duration::measure(AudioFormat::Flac, &flac(44_100, 0)), None);
    // Opus: 48 kHz granules minus pre-skip.
    assert_eq!(
        duration::measure(AudioFormat::Ogg, &opus(48_312, 312)),
        Some(1000)
    );
    let mut vorbis = b"\x01vorbis\0\0\0\0\x01".to_vec();
    vorbis.extend_from_slice(&16_000u32.to_le_bytes());
    vorbis.resize(30, 0);
    let file = [
        ogg_page(0x02, 0, 1, 0, &vorbis),
        ogg_page(0x04, 8000, 1, 1, &[1; 10]),
    ]
    .concat();
    assert_eq!(duration::measure(AudioFormat::Ogg, &file), Some(500));
    let mut corrupt = opus(48_312, 312);
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let mut trailing = opus(48_312, 312);
    trailing.push(0);
    let mut two_streams = opus(48_312, 312);
    two_streams.extend_from_slice(&ogg_page(0, 96_000, 8, 0, &[0; 4]));
    for bad in [corrupt, trailing, two_streams] {
        assert_eq!(duration::measure(AudioFormat::Ogg, &bad), None);
    }
    assert_eq!(
        duration::measure(AudioFormat::Mp4, b"\0\0\0\x18ftypM4A "),
        None
    );
    assert_eq!(
        duration::measure(AudioFormat::Webm, &[0x1A, 0x45, 0xDF, 0xA3]),
        None
    );
}

fn transcription(audio: Vec<u8>, format: AudioFormat) -> TranscriptionRequest {
    TranscriptionRequest::new(
        "company/whisper".into(),
        Arc::from(audio),
        format,
        Some("en".into()),
        None,
        Some(0.0),
        TranscriptionFormat::Json,
    )
}
fn speech(input: &str) -> SpeechRequest {
    SpeechRequest {
        model: "company/tts".into(),
        input: input.into(),
        voice: "en-US-Harper:MAI-Voice-2".into(),
        response_format: SpeechFormat::Mp3,
        speed: None,
    }
}

#[test]
fn request_validation_and_ceilings() {
    let t = transcription(wav(850), AudioFormat::Wav);
    assert!(t.validate().is_ok());
    assert_eq!(t.duration_ms, Some(850));
    // Rounded up to whole seconds plus one second of slack.
    assert_eq!(t.audio_ceiling_ms(), Some(2000));
    assert_eq!(
        t.admission().unit_ceilings,
        MeterUsage {
            input_audio_seconds_ms: Some(2000),
            ..transcription_meters(None)
        }
    );
    assert_eq!(t.admission().output, OutputReservation::PriceCeiling);
    for bad in [
        TranscriptionRequest {
            format: AudioFormat::Mp3,
            ..t.clone()
        },
        TranscriptionRequest {
            audio: Arc::from(&[][..]),
            ..t.clone()
        },
        TranscriptionRequest {
            language: Some("English".into()),
            ..t.clone()
        },
        TranscriptionRequest {
            prompt: Some(" ".into()),
            ..t.clone()
        },
        TranscriptionRequest {
            prompt: Some("x".repeat(TRANSCRIPTION_MAX_PROMPT_BYTES + 1)),
            ..t.clone()
        },
        TranscriptionRequest {
            temperature: Some(1.5),
            ..t.clone()
        },
        TranscriptionRequest {
            temperature: Some(f64::NAN),
            ..t.clone()
        },
        TranscriptionRequest {
            model: String::new(),
            ..t.clone()
        },
    ] {
        assert_eq!(bad.validate(), Err(InferenceError::InvalidRequest));
    }
    let unmeasured = transcription(b"\0\0\0\x18ftypM4A ".to_vec(), AudioFormat::Mp4);
    assert!(unmeasured.validate().is_ok());
    assert_eq!(
        unmeasured.admission().unit_ceilings.input_audio_seconds_ms,
        None
    );

    // Characters are Unicode scalar values, not bytes or UTF-16 units.
    let s = speech("h\u{e9}llo \u{1F44B}");
    assert_eq!(s.input_characters(), 7);
    assert!(s.validate().is_ok());
    let a = s.admission();
    assert_eq!(a.unit_ceilings.input_characters, Some(7));
    assert_eq!(a.unit_ceilings.output_audio_seconds_ms, None);
    assert_eq!(a.unit_ceilings.requests, Some(1));
    assert_eq!(s.usage().meters.unwrap().output_audio_seconds_ms, None);
    for bad in [
        SpeechRequest {
            input: "  ".into(),
            ..s.clone()
        },
        SpeechRequest {
            voice: "../alloy".into(),
            ..s.clone()
        },
        SpeechRequest {
            voice: String::new(),
            ..s.clone()
        },
        SpeechRequest {
            speed: Some(4.5),
            ..s.clone()
        },
        SpeechRequest {
            input: "x".repeat(SPEECH_HARD_MAX_INPUT_CHARS + 1),
            ..s.clone()
        },
    ] {
        assert_eq!(bad.validate(), Err(InferenceError::InvalidRequest));
    }
}

#[test]
fn audio_limits_are_configurable_and_bounded() {
    let limits = AudioLimits::from_lookup(|name| match name {
        "GATEWAY_AUDIO_MAX_UPLOAD_BYTES" => Some("1048576".into()),
        "GATEWAY_AUDIO_SPEECH_MAX_INPUT_CHARS" => Some("12".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(limits.max_upload_bytes, 1024 * 1024);
    assert_eq!(limits.max_speech_input_chars, 12);
    assert_eq!(limits.max_speech_output_bytes, 64 * 1024 * 1024);
    assert_eq!(AudioLimits::default().max_upload_bytes, 25 * 1024 * 1024);
    for (name, bad) in [
        ("GATEWAY_AUDIO_MAX_UPLOAD_BYTES", "12"),
        ("GATEWAY_AUDIO_MAX_UPLOAD_BYTES", "x"),
        ("GATEWAY_AUDIO_SPEECH_MAX_INPUT_CHARS", "0"),
        ("GATEWAY_AUDIO_SPEECH_MAX_OUTPUT_BYTES", "99999999999999"),
    ] {
        assert!(AudioLimits::from_lookup(|n| (n == name).then(|| bad.to_owned())).is_err());
    }
}

// ---------------------------------------------------------------- engine ----

#[derive(Default)]
struct Repo {
    deployments: Mutex<Vec<Deployment>>,
    admissions: Mutex<Vec<(bool, WorkloadAdmission)>>,
    finishes: Mutex<Vec<ExecutionFinish>>,
    finished: tokio::sync::Notify,
}
#[async_trait]
impl InferenceRepository for Repo {
    // No residency in this in-memory repository: nothing to re-check.
    async fn residency_admits(
        &self,
        _deployment: Uuid,
        _planned: Option<&str>,
    ) -> std::result::Result<bool, crate::inference::error::InferenceError> {
        Ok(true)
    }
    async fn guardrails(
        &self,
        _: Uuid,
    ) -> std::result::Result<std::sync::Arc<crate::guardrails::enforce::Policy>, InferenceError>
    {
        Ok(std::sync::Arc::default())
    }
    async fn record_guardrails(
        &self,
        _: &crate::inference::guardrails::GuardrailRecord<'_>,
    ) -> std::result::Result<(), InferenceError> {
        Ok(())
    }
    async fn deployments(&self, _: &Principal, _: &str) -> Result<Vec<Deployment>> {
        Ok(self.deployments.lock().unwrap().clone())
    }
    /// An in-memory list: there is no cache to bypass.
    async fn live_candidates(&self, principal: &Principal, model: &str) -> Result<Vec<Deployment>> {
        self.deployments(principal, model).await
    }
    async fn start(&self, _: &ExecutionStart) -> Result<()> {
        panic!("audio must use admit_workload")
    }
    async fn admit_workload(
        &self,
        record: &ExecutionStart,
        admission: &WorkloadAdmission,
        _: i64,
        _: &Deployment,
    ) -> Result<()> {
        self.admissions
            .lock()
            .unwrap()
            .push((record.streamed, *admission));
        Ok(())
    }
    async fn finish(&self, record: &ExecutionFinish) -> Result<()> {
        self.finishes.lock().unwrap().push(ExecutionFinish {
            id: record.id,
            outcome: record.outcome,
            error: record.error,
            usage: record.usage,
            elapsed_ms: record.elapsed_ms,
        });
        self.finished.notify_one();
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Body {
    Chunks,
    Pending,
    Huge,
    Empty,
    FailMidway,
    WrongType,
}
struct Fake {
    body: Body,
    seconds_ms: Option<u64>,
    calls: AtomicUsize,
    dropped: Arc<AtomicBool>,
}
struct DropSignal(Arc<AtomicBool>);
impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}
#[async_trait]
impl ProviderAdapter for Fake {
    fn id(&self) -> &'static str {
        "fake"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_input: false,
            document_input: false,
            text_chat: false,
            streaming: false,
            tools: false,
        }
    }
    fn supports_protocol(&self, p: ApiProtocol) -> bool {
        matches!(
            p,
            ApiProtocol::AudioTranscriptions | ApiProtocol::AudioSpeech
        )
    }
    fn supports_transcription_request(&self, _: &Deployment, r: &TranscriptionRequest) -> bool {
        r.prompt.is_none()
    }
    fn supports_speech_request(&self, _: &Deployment, r: &SpeechRequest) -> bool {
        r.response_format != SpeechFormat::Opus
    }
    async fn execute(&self, _: &Deployment, _: ChatRequest) -> Result<ProviderOutput> {
        Err(InferenceError::Unsupported)
    }
    async fn execute_audio_transcription(
        &self,
        _: &Deployment,
        request: TranscriptionRequest,
    ) -> Result<TranscriptionResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert!(request.validate().is_ok());
        Ok(TranscriptionResponse {
            text: "hello".into(),
            usage: Usage {
                meters: Some(transcription_meters(self.seconds_ms)),
                ..Usage::default()
            },
        })
    }
    async fn execute_audio_speech(
        &self,
        _: &Deployment,
        request: SpeechRequest,
    ) -> Result<SpeechResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let signal = DropSignal(self.dropped.clone());
        let body = self.body;
        let audio: AudioStream = Box::pin(async_stream::stream! {
            let _signal = signal;
            match body {
                Body::Chunks | Body::WrongType => {
                    yield Ok(Bytes::from_static(b"\xff\xf3a"));
                    yield Ok(Bytes::new());
                    yield Ok(Bytes::from_static(b"bc"));
                }
                Body::Pending => {
                    yield Ok(Bytes::from_static(b"\xff\xf3"));
                    std::future::pending::<()>().await;
                }
                Body::Huge => loop {
                    yield Ok(Bytes::from(vec![0u8; 64 * 1024]));
                },
                Body::Empty => {}
                Body::FailMidway => {
                    yield Ok(Bytes::from_static(b"\xff\xf3"));
                    yield Err(InferenceError::UpstreamUnavailable);
                }
            }
        });
        Ok(SpeechResponse {
            audio,
            content_type: if body == Body::WrongType {
                "audio/wav"
            } else {
                request.response_format.content_type()
            },
            usage: request.usage(),
        })
    }
}

fn principal() -> Principal {
    Principal {
        workspace_id: Uuid::new_v4(),
        key_id: Uuid::new_v4(),
        user_id: None,
    }
}
fn setup(
    body: Body,
    protocol: &str,
    timeout: Duration,
    audio: AudioLimits,
) -> (Engine, Arc<Repo>, Arc<Fake>) {
    let repo = Arc::new(Repo::default());
    repo.deployments.lock().unwrap().push(Deployment {
        image_input: false,
        document_input: false,
        id: Uuid::new_v4(),
        provider: "fake".into(),
        upstream_model: "m".into(),
        credential_ref: "env:KEY".into(),
        endpoint: None,
        region: None,
        supported_protocols: vec![protocol.into()],
    });
    let fake = Arc::new(Fake {
        body,
        seconds_ms: Some(1000),
        calls: AtomicUsize::new(0),
        dropped: Arc::new(AtomicBool::new(false)),
    });
    let mut registry = ProviderRegistry::default();
    registry.register(fake.clone()).unwrap();
    let engine = Engine::new(
        repo.clone(),
        registry,
        EngineLimits {
            request_timeout: timeout,
            audio,
            ..EngineLimits::default()
        },
    )
    .unwrap();
    (engine, repo, fake)
}
const LONG: Duration = Duration::from_secs(30);
async fn collect(mut audio: AudioStream) -> (Vec<u8>, Option<InferenceError>) {
    let mut out = Vec::new();
    while let Some(item) = audio.next().await {
        match item {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(e) => return (out, Some(e)),
        }
    }
    (out, None)
}

#[tokio::test]
async fn transcription_admits_measured_ceiling_and_settles_reported_seconds() {
    let (engine, repo, fake) = setup(
        Body::Chunks,
        "audio_transcriptions",
        LONG,
        AudioLimits::default(),
    );
    let id = Uuid::new_v4();
    let response = engine
        .execute_transcription(principal(), transcription(wav(850), AudioFormat::Wav), id)
        .await
        .unwrap();
    assert_eq!(response.text, "hello");
    let (streamed, admission) = repo.admissions.lock().unwrap()[0];
    assert!(!streamed);
    assert_eq!(admission.kind, WorkloadKind::AudioTranscriptions);
    assert_eq!(admission.unit_ceilings.input_audio_seconds_ms, Some(2000));
    let finish = &repo.finishes.lock().unwrap()[0];
    assert_eq!((finish.id, finish.outcome), (id, Outcome::Succeeded));
    assert_eq!(
        finish.usage.meters.unwrap().input_audio_seconds_ms,
        Some(1000)
    );
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn transcription_above_measured_ceiling_is_withheld_but_recorded() {
    let (engine, repo, _) = setup(
        Body::Chunks,
        "audio_transcriptions",
        LONG,
        AudioLimits::default(),
    );
    let fake = Fake {
        body: Body::Chunks,
        seconds_ms: Some(60_000),
        calls: AtomicUsize::new(0),
        dropped: Arc::new(AtomicBool::new(false)),
    };
    let mut registry = ProviderRegistry::default();
    registry.register(Arc::new(fake)).unwrap();
    let engine = Engine::new(repo.clone(), registry, engine.limits()).unwrap();
    assert_eq!(
        engine
            .execute_transcription(
                principal(),
                transcription(wav(850), AudioFormat::Wav),
                Uuid::new_v4()
            )
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
    let finish = &repo.finishes.lock().unwrap()[0];
    assert_eq!(finish.outcome, Outcome::Failed);
    assert_eq!(
        finish.usage.meters.unwrap().input_audio_seconds_ms,
        Some(60_000)
    );
}

#[tokio::test]
async fn unsupported_or_oversize_transcriptions_never_admit() {
    let limits = AudioLimits {
        max_upload_bytes: 4096,
        ..AudioLimits::default()
    };
    let (engine, repo, fake) = setup(Body::Chunks, "audio_transcriptions", LONG, limits);
    let mut prompted = transcription(wav(100), AudioFormat::Wav);
    prompted.prompt = Some("Names: Ada".into());
    assert_eq!(
        engine
            .execute_transcription(principal(), prompted, Uuid::new_v4())
            .await
            .err(),
        Some(InferenceError::Unsupported)
    );
    assert_eq!(
        engine
            .execute_transcription(
                principal(),
                transcription(wav(1000), AudioFormat::Wav),
                Uuid::new_v4()
            )
            .await
            .err(),
        Some(InferenceError::InvalidRequest)
    );
    // A speech model is never selected for transcription.
    let (engine2, repo2, fake2) = setup(Body::Chunks, "audio_speech", LONG, limits);
    assert_eq!(
        engine2
            .execute_transcription(
                principal(),
                transcription(wav(100), AudioFormat::Wav),
                Uuid::new_v4()
            )
            .await
            .err(),
        Some(InferenceError::Unsupported)
    );
    for (repo, fake) in [(repo, fake), (repo2, fake2)] {
        assert!(repo.admissions.lock().unwrap().is_empty());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn speech_streams_and_settles_only_after_upstream_eof() {
    let (engine, repo, _) = setup(Body::Chunks, "audio_speech", LONG, AudioLimits::default());
    let id = Uuid::new_v4();
    let response = engine
        .execute_speech(principal(), speech("Hi \u{1F44B}"), id)
        .await
        .unwrap();
    assert_eq!(response.content_type, "audio/mpeg");
    let (streamed, admission) = repo.admissions.lock().unwrap()[0];
    assert!(streamed);
    assert_eq!(admission.kind, WorkloadKind::AudioSpeech);
    assert_eq!(admission.unit_ceilings.input_characters, Some(4));
    // Not settled while the body is still open.
    assert!(repo.finishes.lock().unwrap().is_empty());
    let (bytes, error) = collect(response.audio).await;
    assert_eq!((bytes.as_slice(), error), (&b"\xff\xf3abc"[..], None));
    let finish = &repo.finishes.lock().unwrap()[0];
    assert_eq!((finish.id, finish.outcome), (id, Outcome::Succeeded));
    assert_eq!(finish.usage.meters.unwrap().input_characters, Some(4));
    assert_eq!(finish.usage.meters.unwrap().output_audio_seconds_ms, None);
}

#[tokio::test]
async fn dropping_speech_body_cancels_upstream_and_keeps_usage() {
    let (engine, repo, fake) = setup(Body::Pending, "audio_speech", LONG, AudioLimits::default());
    let mut response = engine
        .execute_speech(principal(), speech("Hello"), Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(
        &response.audio.next().await.unwrap().unwrap()[..],
        b"\xff\xf3"
    );
    assert!(!fake.dropped.load(Ordering::SeqCst));
    drop(response);
    assert!(fake.dropped.load(Ordering::SeqCst), "upstream not dropped");
    tokio::time::timeout(Duration::from_secs(3), repo.finished.notified())
        .await
        .unwrap();
    let finish = &repo.finishes.lock().unwrap()[0];
    assert_eq!(finish.outcome, Outcome::Cancelled);
    assert_eq!(finish.usage.meters.unwrap().input_characters, Some(5));
}

#[tokio::test]
async fn speech_failures_abort_the_body_and_are_accounted() {
    let small = AudioLimits {
        max_speech_output_bytes: 64 * 1024,
        ..AudioLimits::default()
    };
    for (body, timeout, expected) in [
        (Body::Huge, LONG, InferenceError::InvalidUpstream),
        (Body::FailMidway, LONG, InferenceError::UpstreamUnavailable),
        (
            Body::Pending,
            Duration::from_millis(50),
            InferenceError::Timeout,
        ),
    ] {
        let (engine, repo, fake) = setup(body, "audio_speech", timeout, small);
        let response = engine
            .execute_speech(principal(), speech("Hello"), Uuid::new_v4())
            .await
            .unwrap();
        let (_, error) = collect(response.audio).await;
        assert_eq!(error, Some(expected));
        let finish = &repo.finishes.lock().unwrap()[0];
        assert_eq!(
            (finish.outcome, finish.error),
            (Outcome::Failed, Some(expected))
        );
        assert!(fake.dropped.load(Ordering::SeqCst));
    }
    // Empty bodies and mismatched media types never return success.
    let (engine, repo, _) = setup(Body::Empty, "audio_speech", LONG, small);
    let response = engine
        .execute_speech(principal(), speech("Hello"), Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(
        collect(response.audio).await,
        (vec![], Some(InferenceError::InvalidUpstream))
    );
    assert_eq!(repo.finishes.lock().unwrap()[0].outcome, Outcome::Failed);
    let (engine, repo, _) = setup(Body::WrongType, "audio_speech", LONG, small);
    assert_eq!(
        engine
            .execute_speech(principal(), speech("Hello"), Uuid::new_v4())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
    assert_eq!(repo.finishes.lock().unwrap()[0].outcome, Outcome::Failed);
}

#[tokio::test]
async fn speech_bounds_and_capabilities_fail_before_admission() {
    let limits = AudioLimits {
        max_speech_input_chars: 12,
        ..AudioLimits::default()
    };
    let (engine, repo, fake) = setup(Body::Chunks, "audio_speech", LONG, limits);
    // 13 scalar values (multibyte included) exceeds the 12-character cap.
    assert_eq!(
        engine
            .execute_speech(
                principal(),
                speech("\u{e9}".repeat(13).as_str()),
                Uuid::new_v4()
            )
            .await
            .err(),
        Some(InferenceError::InvalidRequest)
    );
    let mut opus = speech("Hello");
    opus.response_format = SpeechFormat::Opus;
    assert_eq!(
        engine
            .execute_speech(principal(), opus, Uuid::new_v4())
            .await
            .err(),
        Some(InferenceError::Unsupported)
    );
    assert!(repo.admissions.lock().unwrap().is_empty());
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
    // Exactly at the cap is accepted.
    assert!(
        engine
            .execute_speech(
                principal(),
                speech("\u{e9}".repeat(12).as_str()),
                Uuid::new_v4()
            )
            .await
            .is_ok()
    );
}
