use std::fs::read_to_string;

use chrono::{DateTime, FixedOffset};
use compcol::{gzip::Gzip, vec::compress_to_vec, xz::Xz};
use ed25519_dalek::{SigningKey, VerifyingKey};
use erxi::{ExiOptions, SchemaId};
use oasiscap::v1dot2;
use warn_proto::{Alert, AlertOwned, AncestralWarn, TlvBuilder, TlvElementOwned, WarnPacket};

mod converter;

use converter::Converter;

/// Encode and SIGN the alert, and return the real wire bytes. This goes through
/// the actual encoder rather than summing a hand-maintained constant, so the
/// length can never drift from the layout and signing is genuinely exercised.
fn warn_wire_bytes(alert: &AlertOwned, sk: &SigningKey) -> Vec<u8> {
    let mut tlv = TlvBuilder::new();
    for el in &alert.tlv {
        match el {
            TlvElementOwned::Unused => {
                let _ = tlv.unused();
            }
            TlvElementOwned::HazardName(s) => {
                let _ = tlv.hazard_name(s);
            }
            TlvElementOwned::Polygon(p) => {
                let _ = tlv.polygon(p.as_slice());
            }
            TlvElementOwned::Replaces(r) => {
                let _ = tlv.replaces(r.as_slice());
            }
            TlvElementOwned::Same(sm) => {
                let _ = tlv.same(sm.as_slice());
            }
            TlvElementOwned::Circle(c) => {
                let _ = tlv.circle(c);
            }
        }
    }
    let blob = tlv.into_bytes();
    let wire = Alert {
        flags: alert.flags,
        timestamp_s: alert.timestamp_s,
        event_id: alert.event_id,
        seq: alert.seq,
        hazard_major: alert.hazard_major,
        hazard_minor: alert.hazard_minor,
        urgency: alert.urgency,
        severity: alert.severity,
        certainty: alert.certainty,
        response: alert.response,
        onset_s: alert.onset_s,
        expiry_s: alert.expiry_s,
        tlv: &blob,
        key_id: alert.key_id,
        sig: alert.sig,
    };
    wire.to_bytes(sk)
}

/// Decode and signature-verify wire bytes exactly as a receiver would. The size
/// benchmark asserts this on every alert so a packet that no receiver could
/// accept can never be counted as a delivered byte figure.
fn decodes_and_verifies(bytes: &[u8], vk: &VerifyingKey) -> Result<(), String> {
    let ancestral = AncestralWarn::try_from(bytes).map_err(|e| format!("framing: {e}"))?;
    match ancestral.upgrade_with(vk) {
        Ok(WarnPacket::Alert(_)) => Ok(()),
        Err(e) => Err(format!("upgrade: {e}")),
    }
}

const CAP_SCHEMA: &str = include_str!("cap_schema.xml");
/// Target namespace of the embedded CAP 1.2 schema; used as the EXI stream's
/// schemaId so a decoder can identify the schema out-of-band.
const CAP_SCHEMA_ID: &str = "urn:oasis:names:tc:emergency:cap:1.2";

pub fn main() {
    // Parse the embedded CAP 1.2 XSD once into schema grammars; the
    // schema-informed EXI encoder reuses it for every alert.
    let cap_schema = erxi::xsd::parse_xsd(CAP_SCHEMA).expect("embedded CAP schema must parse");

    // Fixed benchmark key: every packet is really signed, so the 64-byte signature and the
    // 4-byte key id are exercised rather than zero-filled.
    let signing_key = SigningKey::from_bytes(&[42u8; 32]);
    let verifying_key = signing_key.verifying_key();

    let alerts = read_to_string("historical.xml").expect("Unable to read file");
    let mut cap_raw = alerts.split("\0").collect::<Vec<_>>();
    cap_raw.pop();

    // Parse once, then feed the converter in <sent> order.
    //
    // The corpus file is NOT in <sent> order -- 489 of its 999 adjacent pairs are
    // inversions. A CAP <references> entry always points at an EARLIER message, so
    // converting in file order would make referent lookups miss for reasons that
    // are pure file-layout artifact rather than anything about the feed. Sorting
    // is the honest model of a live translator, which sees messages as they are
    // issued. Alerts that do not parse keep their file position; they are skipped
    // before anything is printed, so where they sit is immaterial.
    let mut cap: Vec<(&str, Option<v1dot2::Alert>)> = cap_raw
        .iter()
        .map(|raw| (*raw, raw.parse::<v1dot2::Alert>().ok()))
        .collect();
    cap.sort_by_key(|(_, parsed)| {
        parsed
            .as_ref()
            .map(|a| Into::<DateTime<FixedOffset>>::into(a.sent).timestamp())
    });

    let mut converter = Converter::new();

    // Schemaless strict EXI (streaming).
    let exi_opts = ExiOptions::default().with_strict();
    // Strict + compressed EXI. The schema-informed variant additionally embeds
    // the CAP grammars and records the schemaId in the header; the schemaless
    // variant is the baseline that isolates the schema's contribution.
    let exi_schema_opts = ExiOptions::default()
        .with_strict()
        .with_compression()
        .with_schema_id(SchemaId::Id(CAP_SCHEMA_ID.to_string()));
    let exi_baseline_opts = ExiOptions::default().with_strict().with_compression();

    // Running totals over the alerts that encode cleanly under every codec.
    let mut counted = 0usize;
    let mut schema_skipped = 0usize;
    let mut warn_skipped = 0usize;
    // CAP Update/Cancel messages: the packets the missing ALERT bit made
    // undecodable, tracked so the size run reports how much of it they are.
    let mut updates = 0usize;
    let mut cancels = 0usize;

    println!(
        "raw size, gzip size, xz size, exi size, exi baseline size, exi schema size, warn size,"
    );

    for (i, parsed) in cap.iter() {
        // Convert FIRST, before any codec can `continue` out of the loop. A real
        // translator advances its event table on every alert it receives; whether
        // some baseline codec happens to reject the XML is irrelevant to it, and
        // letting a skip suppress the state update would silently turn later
        // references to that message into unresolvable ones.
        let warn = parsed.as_ref().and_then(|a| converter.convert(a));

        let raw_size = i.len();
        let gzip_size = compress_to_vec::<Gzip>(i.as_bytes()).unwrap().len();
        let xz_size = compress_to_vec::<Xz>(i.as_bytes()).unwrap().len();

        let mut exi_writer = Vec::new();
        erxi::encode_xml_stream(i.as_bytes(), &mut exi_writer, &exi_opts, None).unwrap();
        let exi_size = exi_writer.len();

        // Schema-informed compressed EXI. The streaming API rejects compression
        // (Spec 9), so use the batch API: XML -> events -> schema encode.
        // A single non-conforming alert must not abort the whole run.
        let events = match erxi::parse_xml_events_from_str(i, &exi_schema_opts) {
            Ok(events) => events,
            Err(_) => {
                schema_skipped += 1;
                continue;
            }
        };
        let exi_schema_size = match erxi::encode_with_schema(&events, &exi_schema_opts, &cap_schema)
        {
            Ok(bytes) => bytes.len(),
            Err(_) => {
                schema_skipped += 1;
                continue;
            }
        };
        let exi_baseline_size = match erxi::encoder::encode(&events, &exi_baseline_opts) {
            Ok(bytes) => bytes.len(),
            Err(_) => {
                schema_skipped += 1;
                continue;
            }
        };

        let warn_size = match warn {
            Some(alert) => {
                let bytes = warn_wire_bytes(&alert, &signing_key);
                // Every emitted packet must survive a receiver's decode path,
                // signature check included. UPDATE and CANCEL packets used to
                // fail here because they were emitted without the ALERT type
                // bit, so their byte counts described undeliverable packets.
                if let Err(e) = decodes_and_verifies(&bytes, &verifying_key) {
                    let id = parsed
                        .as_ref()
                        .map(|a| a.identifier.as_ref())
                        .unwrap_or("?");
                    panic!("alert {id} produced a packet no receiver can decode: {e}");
                }
                if alert.flags.is_update() {
                    updates += 1;
                }
                if alert.flags.is_cancel() {
                    cancels += 1;
                }
                bytes.len()
            }
            None => {
                warn_skipped += 1;
                continue;
            }
        };

        counted += 1;
        println!(
            "{raw_size}, {gzip_size}, {xz_size}, {exi_size}, {exi_baseline_size}, {exi_schema_size}, {warn_size},"
        );
    }
    eprintln!("counted: {counted}, schema skipped: {schema_skipped}, warn skipped: {warn_skipped}");
    eprintln!(
        "every counted packet decoded and verified; {updates} carried UPDATE and {cancels} CANCEL"
    );

    let s = &converter.stats;
    eprintln!(
        "truncated at the 16-item cap -- SAME: {} alert(s), Replaces: {} alert(s)",
        s.same_truncated, s.replaces_truncated
    );
    eprintln!(
        "identity: {} distinct VTEC event(s), peak {} live concurrently; \
         {} alert(s) had no parseable VTEC ({} of those carried references)",
        s.distinct_events, s.peak_live_events, s.no_vtec, s.no_vtec_with_refs
    );
    eprintln!(
        "references: {} entr(ies) across {} alert(s) -- {} same-event (now implicit), \
         {} unresolvable (dropped), {} cross-event kept; {} alert(s) emit a Replaces TLV",
        s.refs_total,
        s.alerts_with_refs,
        s.refs_same_event,
        s.refs_unresolvable,
        s.refs_cross_event,
        s.alerts_emitting_replaces
    );
    eprintln!(
        "Replaces on the wire: {} entr(ies) across {} alert(s), largest TLV {} entr(ies) \
         -- these are post-deduplication, and are what actually costs bytes",
        s.replaces_entries_emitted, s.alerts_emitting_replaces, s.replaces_max_entries
    );
}
