use super::*;
use ed25519_dalek::SigningKey;

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[42u8; 32])
}

fn make_alert<'t>(tlv: &'t [u8]) -> Alert<'t> {
    Alert {
        flags: 0x8001,
        timestamp_s: 1_700_000_000,
        event_id: 99,
        seq: 3,
        ttl_s: 3600,
        hazard_major: 1,
        hazard_minor: 2,
        urgency: 3,
        severity: 4,
        certainty: 5,
        response: 6,
        onset_s: 1_700_000_100,
        expiry_s: 1_700_003_600,
        effective_time_s: 1_700_000_200,
        epicenter_lat: 37_500_000,
        epicenter_lon: -122_000_000,
        radius_10m: 500,
        tlv,
        key_id: 1,
        sig: [0u8; 64],
    }
}

fn encode_and_decode(alert: &Alert<'_>) -> Vec<u8> {
    let sk = signing_key();
    alert.to_bytes(&sk)
}

fn round_trip(alert: Alert<'_>) -> Alert<'_> {
    let sk = signing_key();
    let vk = sk.verifying_key();
    let encoded = alert.to_bytes(&sk);
    let bytes: &'static [u8] = Box::leak(encoded.into_boxed_slice());
    let ancestral = AncestralWarn::try_from(bytes).unwrap();
    let WarnPacket::Alert(decoded) = ancestral.upgrade_with(vk).unwrap();
    decoded
}

fn make_polygon(points: &[PolygonPoint]) -> Polygon {
    let mut p = Polygon::default();
    for (i, pt) in points.iter().enumerate() {
        p.inner[i] = *pt;
    }
    p.len = points.len();
    p
}

fn make_replaces(ids: &[u32]) -> Replaces {
    let mut r = Replaces::default();
    for (i, id) in ids.iter().enumerate() {
        r.inner[i] = *id;
    }
    r.len = ids.len();
    r
}

#[test]
fn alert_round_trip_basic() {
    let original = make_alert(&[]);
    let decoded = round_trip(original);

    assert_eq!(decoded.flags, original.flags);
    assert_eq!(decoded.timestamp_s, original.timestamp_s);
    assert_eq!(decoded.event_id, original.event_id);
    assert_eq!(decoded.seq, original.seq);
    assert_eq!(decoded.ttl_s, original.ttl_s);
    assert_eq!(decoded.hazard_major, original.hazard_major);
    assert_eq!(decoded.hazard_minor, original.hazard_minor);
    assert_eq!(decoded.urgency, original.urgency);
    assert_eq!(decoded.severity, original.severity);
    assert_eq!(decoded.certainty, original.certainty);
    assert_eq!(decoded.response, original.response);
    assert_eq!(decoded.onset_s, original.onset_s);
    assert_eq!(decoded.expiry_s, original.expiry_s);
    assert_eq!(decoded.effective_time_s, original.effective_time_s);
    assert_eq!(decoded.epicenter_lat, original.epicenter_lat);
    assert_eq!(decoded.epicenter_lon, original.epicenter_lon);
    assert_eq!(decoded.radius_10m, original.radius_10m);
    assert_eq!(decoded.key_id, original.key_id);
    assert_eq!(decoded.tlv, original.tlv);
}

#[test]
fn alert_round_trip_extreme_coords() {
    let original = Alert {
        epicenter_lat: i32::MIN,
        epicenter_lon: i32::MAX,
        ..make_alert(&[])
    };
    let decoded = round_trip(original);
    assert_eq!(decoded.epicenter_lat, i32::MIN);
    assert_eq!(decoded.epicenter_lon, i32::MAX);
}

#[test]
fn alert_round_trip_max_timestamps() {
    let original = Alert {
        timestamp_s: u64::MAX,
        onset_s: u64::MAX,
        expiry_s: u64::MAX,
        effective_time_s: u64::MAX,
        ..make_alert(&[])
    };
    let decoded = round_trip(original);
    assert_eq!(decoded.timestamp_s, u64::MAX);
    assert_eq!(decoded.onset_s, u64::MAX);
    assert_eq!(decoded.expiry_s, u64::MAX);
    assert_eq!(decoded.effective_time_s, u64::MAX);
}

#[test]
fn alert_round_trip_zero_fields() {
    let original = Alert {
        event_id: 0,
        seq: 0,
        ttl_s: 0,
        radius_10m: 0,
        key_id: 0,
        ..make_alert(&[])
    };
    let decoded = round_trip(original);
    assert_eq!(decoded.event_id, 0);
    assert_eq!(decoded.seq, 0);
    assert_eq!(decoded.ttl_s, 0);
    assert_eq!(decoded.radius_10m, 0);
    assert_eq!(decoded.key_id, 0);
}

#[test]
fn tlv_round_trip_hazard_name() {
    let mut buf = [0u8; 32];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w.hazard_name("Earthquake").unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tlvs, [TlvElement::HazardName("Earthquake")]);
}

#[test]
fn tlv_round_trip_polygon_one_point() {
    let pt = PolygonPoint::new(10, -20);
    let mut buf = [0u8; 16];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w.polygon(&[pt]).unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tlvs, [TlvElement::Polygon(make_polygon(&[pt]))]);
}

#[test]
fn tlv_round_trip_polygon_max_points() {
    let points: Vec<_> = (0..8).map(|i| PolygonPoint::new(i, -i)).collect();
    let mut buf = [0u8; 8 * 8 + 2];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w.polygon(&points).unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tlvs, [TlvElement::Polygon(make_polygon(&points))]);
}

#[test]
fn tlv_round_trip_replaces_one_id() {
    let mut buf = [0u8; 8];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w.replaces(&[0xDEAD_BEEF]).unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tlvs, [TlvElement::Replaces(make_replaces(&[0xDEAD_BEEF]))]);
}

#[test]
fn tlv_round_trip_replaces_max_ids() {
    let ids: Vec<u32> = (1..=16).collect();
    let mut buf = [0u8; 16 * 4 + 2];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w.replaces(&ids).unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tlvs, [TlvElement::Replaces(make_replaces(&ids))]);
}

#[test]
fn tlv_round_trip_multi_element() {
    let pts = [
        PolygonPoint::new(37_500_000, -122_000_000),
        PolygonPoint::new(38_000_000, -121_500_000),
    ];
    let mut buf = [0u8; 128];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w.hazard_name("Flood").unwrap();
        w.polygon(&pts).unwrap();
        w.replaces(&[7, 8]).unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        tlvs,
        [
            TlvElement::HazardName("Flood"),
            TlvElement::Polygon(make_polygon(&pts)),
            TlvElement::Replaces(make_replaces(&[7, 8])),
        ]
    );
}

#[test]
fn tlv_round_trip_empty() {
    let tlvs: Vec<_> = TlvReader::new(&[]).collect::<Result<_, _>>().unwrap();
    assert!(tlvs.is_empty());
}

#[test]
fn tlv_unused_element() {
    let mut buf = [0u8; 8];
    let len = {
        let mut w = TlvWriter::new(&mut buf);
        w._unused().unwrap();
        w.len()
    };
    let tlvs: Vec<_> = TlvReader::new(&buf[..len])
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(tlvs, [TlvElement::Unused]);
}

#[test]
fn alert_round_trip_with_tlv() {
    let pts = [
        PolygonPoint::new(37_500_000, -122_000_000),
        PolygonPoint::new(38_000_000, -121_500_000),
    ];
    let mut tlv_buf = [0u8; 128];
    let tlv_len = {
        let mut w = TlvWriter::new(&mut tlv_buf);
        w.hazard_name("Flood").unwrap();
        w.polygon(&pts).unwrap();
        w.replaces(&[7, 8]).unwrap();
        w.len()
    };

    let original = make_alert(&tlv_buf[..tlv_len]);
    let decoded = round_trip(original);

    assert_eq!(decoded.tlv, original.tlv);

    let tlvs: Vec<_> = decoded.tlvs().collect::<Result<_, _>>().unwrap();
    assert_eq!(tlvs[0], TlvElement::HazardName("Flood"));
    assert_eq!(tlvs[1], TlvElement::Polygon(make_polygon(&pts)));
    assert_eq!(tlvs[2], TlvElement::Replaces(make_replaces(&[7, 8])));
}

#[test]
fn tlv_error_polygon_too_many_points() {
    let points: Vec<_> = (0..9).map(|i| PolygonPoint::new(i, i)).collect();
    let mut buf = [0u8; 256];
    let mut w = TlvWriter::new(&mut buf);
    assert_eq!(w.polygon(&points).unwrap_err(), TlvError::Format);
}

#[test]
fn tlv_error_replaces_too_many_ids() {
    let ids: Vec<u32> = (0..17).collect();
    let mut buf = [0u8; 256];
    let mut w = TlvWriter::new(&mut buf);
    assert_eq!(w.replaces(&ids).unwrap_err(), TlvError::Format);
}

#[test]
fn tlv_error_buffer_too_small() {
    let mut buf = [0u8; 3];
    let mut w = TlvWriter::new(&mut buf);
    assert_eq!(w.hazard_name("Hi").unwrap_err(), TlvError::Size);
}

#[test]
fn tlv_reader_error_truncated_body() {
    let raw = [1u8, 10, b'a', b'b', b'c'];
    let mut reader = TlvReader::new(&raw);
    assert_eq!(reader.next(), Some(Err(TlvError::Size)));
    assert_eq!(reader.next(), None);
}

#[test]
fn tlv_reader_error_unknown_variant() {
    let raw = [0xFFu8, 0];
    let mut reader = TlvReader::new(&raw);
    assert_eq!(reader.next(), Some(Err(TlvError::Variant)));
}

#[test]
fn tlv_reader_error_unused_nonzero_len() {
    let raw = [0u8, 1, 0xFF];
    let mut reader = TlvReader::new(&raw);
    assert_eq!(reader.next(), Some(Err(TlvError::Format)));
}

#[test]
fn tlv_reader_error_invalid_utf8() {
    let raw = [1u8, 2, 0xFF, 0xFE];
    let mut reader = TlvReader::new(&raw);
    assert_eq!(reader.next(), Some(Err(TlvError::Format)));
}

#[test]
fn tlv_reader_error_polygon_non_multiple_size() {
    let raw = [2u8, 5, 0, 0, 0, 0, 0];
    let mut reader = TlvReader::new(&raw);
    assert_eq!(reader.next(), Some(Err(TlvError::Format)));
}

#[test]
fn tlv_reader_error_replaces_non_multiple_size() {
    let raw = [3u8, 3, 0, 0, 0];
    let mut reader = TlvReader::new(&raw);
    assert_eq!(reader.next(), Some(Err(TlvError::Format)));
}

#[test]
fn decode_error_too_short() {
    assert_eq!(
        AncestralWarn::try_from([0u8; 5].as_slice()),
        Err(DecodeError::Size)
    );
}

#[test]
fn decode_error_empty() {
    assert_eq!(
        AncestralWarn::try_from([].as_slice()),
        Err(DecodeError::Size)
    );
}

#[test]
fn upgrade_error_bad_magic() {
    let sk = signing_key();
    let mut encoded = make_alert(&[]).to_bytes(&sk);
    encoded[0] = b'X';
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert!(matches!(
        ancestral.upgrade_with(sk.verifying_key()),
        Err(UpgradeError::Magic)
    ));
}

#[test]
fn upgrade_error_bad_major_version() {
    let sk = signing_key();
    let mut encoded = make_alert(&[]).to_bytes(&sk);
    encoded[4] = 99;
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert!(matches!(
        ancestral.upgrade_with(sk.verifying_key()),
        Err(UpgradeError::MajorVersion(99))
    ));
}

#[test]
fn upgrade_error_bad_signature() {
    let sk = signing_key();
    let mut encoded = make_alert(&[]).to_bytes(&sk);
    let last = encoded.len() - 1;
    encoded[last] ^= 0xFF;
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert!(matches!(
        ancestral.upgrade_with(sk.verifying_key()),
        Err(UpgradeError::Signature(_))
    ));
}

#[test]
fn upgrade_error_wrong_key() {
    let sk = signing_key();
    let wrong_sk = SigningKey::from_bytes(&[99u8; 32]);
    let encoded = make_alert(&[]).to_bytes(&sk);
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert!(matches!(
        ancestral.upgrade_with(wrong_sk.verifying_key()),
        Err(UpgradeError::Signature(_))
    ));
}

#[test]
fn encode_into_exact_size_succeeds() {
    let sk = signing_key();
    let alert = make_alert(&[]);
    let mut buf = vec![0u8; alert.encoded_len()];
    assert!(alert.encode_into(&mut buf, &sk).is_ok());
}

#[test]
fn encode_into_one_byte_short_fails() {
    let sk = signing_key();
    let alert = make_alert(&[]);
    let mut buf = vec![0u8; alert.encoded_len() - 1];
    assert_eq!(alert.encode_into(&mut buf, &sk), Err(EncodeError::Size));
}

#[test]
fn encode_into_larger_buffer_returns_correct_slice() {
    let sk = signing_key();
    let alert = make_alert(&[]);
    let mut buf = vec![0u8; alert.encoded_len() + 128];
    let written = alert.encode_into(&mut buf, &sk).unwrap();
    assert_eq!(written.len(), alert.encoded_len());
}

#[test]
fn encoded_len_increases_with_tlv() {
    let len_empty = make_alert(&[]).encoded_len();
    let tlv_payload = [1u8, 3, b'F', b'o', b'o'];
    let len_with_tlv = make_alert(&tlv_payload).encoded_len();
    assert_eq!(len_with_tlv, len_empty + tlv_payload.len());
}

#[test]
fn tlv_writer_is_empty_initially() {
    let mut buf = [0u8; 16];
    let w = TlvWriter::new(&mut buf);
    assert!(w.is_empty());
    assert_eq!(w.len(), 0);
}

#[test]
fn tlv_writer_finish_returns_written_slice() {
    let mut buf = [0u8; 16];
    let written = {
        let mut w = TlvWriter::new(&mut buf);
        w._unused().unwrap();
        w.finish()
    };
    assert_eq!(written, &[0u8, 0u8]);
}

#[test]
fn version_from_packet_matches_const() {
    let encoded = encode_and_decode(&make_alert(&[]));
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert_eq!(ancestral.version(), consts::VERSION);
}

#[test]
fn ancestral_extracts_basic_info_without_key() {
    let original = make_alert(&[]);
    let encoded = encode_and_decode(&original);
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();

    assert_eq!(ancestral.magic(), *b"WARN");
    assert!(ancestral.has_valid_magic());
    assert_eq!(ancestral.version(), consts::VERSION);
    assert!(ancestral.is_supported());
    assert_eq!(ancestral.key_id(), original.key_id);
    // The signature is the last 64 bytes of the packet.
    assert_eq!(ancestral.signature().as_slice(), &encoded[encoded.len() - 64..]);
    // The body is everything between the 6-byte prefix and the key_id + sig.
    assert_eq!(ancestral.body(), &encoded[6..encoded.len() - 64 - 4]);
}

#[test]
fn ancestral_peek_alert_recovers_event_id_without_key() {
    let original = make_alert(&[]);
    let encoded = encode_and_decode(&original);
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();

    let peeked = ancestral.peek_alert().expect("flag bit marks an ALERT");
    assert_eq!(peeked.event_id, original.event_id);
    assert_eq!(peeked.seq, original.seq);
    assert_eq!(peeked.flags, original.flags);
    assert_eq!(peeked.hazard_major, original.hazard_major);
    assert_eq!(peeked.epicenter_lat, original.epicenter_lat);
    assert_eq!(peeked.key_id, original.key_id);
}

#[test]
fn ancestral_peek_alert_none_when_not_alert() {
    // Clear the high "ALERT" flag bit (it's the first body byte's MSB, little-endian).
    let mut original = make_alert(&[]);
    original.flags = 0x0001;
    let encoded = encode_and_decode(&original);
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert!(ancestral.peek_alert().is_none());
}

#[test]
fn ancestral_bad_magic_still_extracts_info() {
    let mut encoded = encode_and_decode(&make_alert(&[]));
    encoded[0] = b'X';
    let ancestral = AncestralWarn::try_from(encoded.as_slice()).unwrap();
    assert!(!ancestral.has_valid_magic());
    assert_eq!(ancestral.magic(), [b'X', b'A', b'R', b'N']);
}

#[test]
fn ffi_encode_with_key_matches_seed_path() {
    use crate::ffi::*;
    let seed = [42u8; WARN_KEY_LEN];
    let f = WarnAlertFields {
        flags: 0x8001, timestamp_s: 1_700_000_000, event_id: 99, seq: 3, ttl_s: 3600,
        hazard_major: 1, hazard_minor: 2, urgency: 3, severity: 4, certainty: 5, response: 6,
        onset_s: 1_700_000_100, expiry_s: 1_700_003_600, effective_time_s: 1_700_000_200,
        epicenter_lat: 37_500_000, epicenter_lon: -122_000_000, radius_10m: 500, key_id: 1,
    };
    let tlv = [1u8, 2, b'h', b'i'];
    let (mut a, mut b) = ([0u8; 256], [0u8; 256]);
    let (mut na, mut nb) = (0usize, 0usize);
    unsafe {
        assert_eq!(warn_alert_encode(&f, tlv.as_ptr(), tlv.len(), seed.as_ptr(),
            a.as_mut_ptr(), a.len(), &mut na), WarnStatus::Ok);
        let key = warn_signing_key_new(seed.as_ptr());
        assert!(!key.is_null());
        assert_eq!(warn_alert_encode_with_key(&f, tlv.as_ptr(), tlv.len(), key,
            b.as_mut_ptr(), b.len(), &mut nb), WarnStatus::Ok);
        warn_signing_key_free(key);
    }
    assert_eq!(&a[..na], &b[..nb], "cached-key encode must be byte-identical");
}
