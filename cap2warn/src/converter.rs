//! Stateful CAP -> WARN conversion.
//!
//! The earlier converter was stateless: `event_id` was an FNV hash of the CAP
//! `<identifier>`, which is *per message*, and `seq` was hardcoded 0. Every
//! update of one event therefore got a different `event_id` and an identical
//! `seq`, so a receiver had no way to tell that two messages describe the same
//! event. The Replaces TLV was consequently the only supersession mechanism,
//! which is what made truncating it at 16 entries dangerous.
//!
//! This converter keys identity on the NWS Primary VTEC string instead, which is
//! stable across an event's whole update history. That buys two things:
//!
//! 1. **Same-event supersession becomes implicit** -- same `event_id` plus a
//!    newer `timestamp_s` wins -- at zero Replaces bytes, and supersedes the
//!    event's *entire* prior history rather than only its last 16 messages.
//! 2. **Replaces shrinks to the event boundary**: it now carries only genuine
//!    cross-event supersessions (upgrades and consolidations), which are the one
//!    thing a receiver cannot reconstruct on its own.
//!
//! The cost is statefulness. `seq` is a per-event monotonic counter that cannot
//! be derived from message content -- deriving it from `<onset>` was tested and
//! fails, since onset drifts across updates in 77 of 116 multi-message events. A
//! deployed translator must therefore *persist* the counters: a receiver holding
//! event E at seq 40 will reject a restarted E at seq 1 as stale. This benchmark
//! keeps the tables in memory for the duration of a run; persistence is the
//! production seam, and it sharpens the existing translator-as-root-of-trust
//! discussion rather than adding a new failure mode.
//!
//! P-VTEC is an NWS mechanism absent from international CAP, so an event-keyed
//! identity model is a US-feed dependency and belongs in threats to validity.

use std::collections::HashMap;

use chrono::{DateTime, FixedOffset};
use geo::{ConvexHull, Coord, LineString};
use oasiscap::v1dot2;
use warn_proto::{
    AlertOwned, Circle as WarnCircle, Flags, Polygon, PolygonPoint, Replaces, Same, TlvElementOwned,
};

/// Hard byte bound on the Replaces list. Under boundary-only Replaces the corpus
/// never comes close (max 2 distinct cross-event referents), but the format field
/// is bounded at 16 and the cap keeps the worst case bounded if a live feed
/// behaves differently than this sample.
const REPLACES_CAP: usize = 16;

/// Hard byte bound on the SAME code list. 16 is where an 8-point POLYGON
/// (2 + 8*8 = 66 B) becomes the smaller encoding than the code list (2 + 4N), so
/// truncating here costs the same bytes as the spec's POLYGON fallback while
/// fabricating no coordinates.
const SAME_CAP: usize = 16;

/// FNV-1a, 32-bit. Used for both the VTEC-keyed event id and the no-VTEC
/// fallback so the two live in the same id space.
fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// The stable half of an NWS Primary VTEC string.
///
/// P-VTEC looks like `/O.CON.KAPX.BH.S.0008.000000T0000Z-190829T0400Z/`:
/// product class, action, office, phenomenon, significance, event tracking
/// number, then the event window. Only (office, phenomenon, significance, ETN)
/// is stable across an event's updates -- the action code is precisely what
/// changes from message to message (NEW -> CON -> EXT -> EXP), and the window
/// moves as the event is extended.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct VtecKey {
    pub office: String,
    pub phenomenon: String,
    pub significance: String,
    pub etn: u16,
}

impl VtecKey {
    /// Parse the stable key out of a P-VTEC string, or `None` if it does not
    /// have the expected seven dot-separated fields.
    pub fn parse(raw: &str) -> Option<Self> {
        let body = raw.trim().trim_start_matches('/').trim_end_matches('/');
        let f: Vec<&str> = body.split('.').collect();
        if f.len() != 7 {
            return None;
        }
        // f[0] product class and f[1] action are deliberately excluded: the
        // action is what varies across an event's updates.
        if f[2].is_empty() || f[3].is_empty() || f[4].is_empty() {
            return None;
        }
        Some(Self {
            office: f[2].to_ascii_uppercase(),
            phenomenon: f[3].to_ascii_uppercase(),
            significance: f[4].to_ascii_uppercase(),
            etn: f[5].parse().ok()?,
        })
    }

    /// Canonical string form, hashed to produce the event id.
    ///
    /// NOTE: the ETN rolls over annually, so a translator running across a year
    /// boundary must fold the VTEC year into this key. The evaluation corpus
    /// spans 2019-08-24..2019-10-31, so it cannot exercise that path.
    pub fn canonical(&self) -> String {
        format!(
            "{}.{}.{}.{:04}",
            self.office, self.phenomenon, self.significance, self.etn
        )
    }

    pub fn event_id(&self) -> u32 {
        fnv1a(&self.canonical())
    }
}

/// Per-event translator state. This is the table a production translator must
/// persist.
#[derive(Debug, Clone)]
struct EventState {
    event_id: u32,
    /// Monotonic per-event counter. `u16`, and the longest chain in the corpus is
    /// 93 messages, so wrap is not reachable here; `saturating_add` keeps a
    /// pathological event from silently wrapping back to a stale-looking seq.
    next_seq: u16,
    /// Latest expiry seen for this event, used only to report how large the live
    /// table gets. Nothing is evicted during a benchmark run -- see `Converter`.
    expiry_s: u64,
}

/// Counters reported at the end of a run. These are the numbers that justify the
/// design, so they are collected rather than asserted.
#[derive(Debug, Default, Clone)]
pub struct Stats {
    /// Alerts whose SAME code list exceeded `SAME_CAP` and was truncated.
    pub same_truncated: usize,
    /// Alerts whose Replaces list exceeded `REPLACES_CAP` and was truncated.
    pub replaces_truncated: usize,
    /// Alerts with no parseable P-VTEC, which fall back to per-message identity.
    pub no_vtec: usize,
    /// ...of which how many carry `<references>`, i.e. how often the fallback
    /// path actually matters for supersession.
    pub no_vtec_with_refs: usize,
    /// Alerts carrying at least one `<references>` entry.
    pub alerts_with_refs: usize,
    /// Alerts that ended up emitting a Replaces TLV.
    pub alerts_emitting_replaces: usize,
    /// Total `<references>` entries seen.
    pub refs_total: usize,
    /// ...dropped because the referent belongs to the same event (now implicit).
    pub refs_same_event: usize,
    /// ...dropped because the referent was never seen by this translator.
    pub refs_unresolvable: usize,
    /// ...kept as genuine cross-event supersession, before deduplication.
    pub refs_cross_event: usize,
    /// Replaces entries actually written to the wire, i.e. after collapsing
    /// several messages of one prior event into a single id. This, not
    /// `refs_cross_event`, is what costs bytes.
    pub replaces_entries_emitted: usize,
    /// Largest number of entries in any one Replaces TLV.
    pub replaces_max_entries: usize,
    /// Distinct VTEC events seen over the whole run.
    pub distinct_events: usize,
    /// Largest number of simultaneously unexpired events in the table.
    pub peak_live_events: usize,
}

/// Stateful CAP -> WARN translator.
///
/// Nothing is evicted during a run. Evicting an expired event would also drop
/// its `<identifier>` entries, turning later references to it into
/// unresolvable ones and silently moving the measured numbers; eviction is a
/// production memory concern, not a measurement one. `peak_live_events` reports
/// what a translator that *did* evict on expiry would have had to hold.
///
/// Alerts must be fed in `<sent>` order. A `<references>` entry always points at
/// an earlier message, so out-of-order input makes referent lookups miss for
/// reasons that are pure input-layout artifact.
#[derive(Debug, Default)]
pub struct Converter {
    events: HashMap<VtecKey, EventState>,
    /// CAP `<identifier>` -> the event id that message was published under. This
    /// is what turns a reference (which names a *message*) into an event, and so
    /// what lets a same-event reference be recognised and dropped.
    by_identifier: HashMap<String, u32>,
    pub stats: Stats,
}

impl Converter {
    pub fn new() -> Self {
        Self::default()
    }

    /// CAP `<category>` -> WarnMajorCategory. The enum was written as a 1:1 map
    /// of the twelve CAP 1.2 category values, so this is a transcription, not a
    /// judgement.
    fn major_of(c: v1dot2::Category) -> u8 {
        match c {
            v1dot2::Category::Geo => 0x1,
            v1dot2::Category::Met => 0x2,
            v1dot2::Category::Safety => 0x3,
            v1dot2::Category::Security => 0x4,
            v1dot2::Category::Rescue => 0x5,
            v1dot2::Category::Fire => 0x6,
            v1dot2::Category::Health => 0x7,
            v1dot2::Category::Env => 0x8,
            v1dot2::Category::Transport => 0x9,
            v1dot2::Category::Infra => 0xA,
            v1dot2::Category::CBRNE => 0xB,
            v1dot2::Category::Other => 0xFF,
        }
    }

    /// First parseable P-VTEC across the alert's info blocks. Every alert in the
    /// corpus that carries VTEC at all announces exactly one distinct event, so
    /// taking the first is not a lossy choice here.
    fn vtec_key(alert: &v1dot2::Alert) -> Option<VtecKey> {
        alert
            .info
            .iter()
            .filter_map(|info| info.parameters.get("VTEC"))
            .find_map(VtecKey::parse)
    }

    /// Assign `(event_id, seq)` and record the message identifier so that later
    /// alerts referencing it can be resolved to an event.
    fn identity(&mut self, alert: &v1dot2::Alert, expiry_s: u64) -> (u32, u16) {
        let has_refs = alert.references.is_some();
        let (event_id, seq) = match Self::vtec_key(alert) {
            Some(key) => {
                let state = self
                    .events
                    .entry(key.clone())
                    .or_insert_with(|| EventState {
                        event_id: key.event_id(),
                        next_seq: 0,
                        expiry_s,
                    });
                let seq = state.next_seq;
                state.next_seq = state.next_seq.saturating_add(1);
                state.expiry_s = state.expiry_s.max(expiry_s);
                (state.event_id, seq)
            }
            None => {
                // No stable identity available. Fall back to the old per-message
                // scheme: this message is its own event, at seq 0. In the corpus
                // 133 alerts land here and exactly one of them carries
                // references, so the path is nearly unexercised -- but for a
                // non-NWS feed it would be the common case, not the exception.
                self.stats.no_vtec += 1;
                if has_refs {
                    self.stats.no_vtec_with_refs += 1;
                }
                (fnv1a(alert.identifier.as_ref()), 0)
            }
        };
        self.by_identifier
            .insert(alert.identifier.as_ref().to_string(), event_id);
        (event_id, seq)
    }

    /// Boundary-only Replaces: keep a reference only when it crosses an event
    /// boundary.
    ///
    /// Three outcomes per `<references>` entry:
    /// - referent resolves to *this* event -> drop. Supersession within an event
    ///   is now carried by `event_id` + `timestamp_s` at zero bytes.
    /// - referent resolves to a *different* event -> keep. This is a genuine
    ///   upgrade or consolidation (e.g. KMSO WS.W 0012 superseding WS.A 0008),
    ///   and is the one relationship a receiver cannot infer.
    /// - referent was never seen -> drop, counted. FIDELITY CAVEAT: emitting the
    ///   hash of an unseen identifier is dead weight, because the receiver has no
    ///   way to match it either. But a receiver therefore cannot learn about a
    ///   cross-event supersession whose referent this translator never saw. In
    ///   this 1000-alert sample most referents fall outside the window; a live
    ///   feed would have seen them.
    fn boundary_replaces(&mut self, alert: &v1dot2::Alert, event_id: u32) -> Option<Replaces> {
        let refs = alert.references.as_ref()?;
        self.stats.alerts_with_refs += 1;

        let mut ids: Vec<u32> = Vec::new();
        for r in refs.as_slice() {
            self.stats.refs_total += 1;
            match self.by_identifier.get(r.identifier.as_ref()) {
                None => self.stats.refs_unresolvable += 1,
                Some(&id) if id == event_id => self.stats.refs_same_event += 1,
                Some(&id) => {
                    self.stats.refs_cross_event += 1;
                    // Many messages of one prior event collapse to one entry.
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
        }

        if ids.is_empty() {
            return None;
        }
        if ids.len() > REPLACES_CAP {
            self.stats.replaces_truncated += 1;
            ids.truncate(REPLACES_CAP);
        }
        let rep = Replaces::from_ids(&ids).ok()?;
        self.stats.alerts_emitting_replaces += 1;
        self.stats.replaces_entries_emitted += ids.len();
        self.stats.replaces_max_entries = self.stats.replaces_max_entries.max(ids.len());
        Some(rep)
    }

    /// Location TLVs. Unchanged from the stateless converter, but moved here so
    /// the whole CAP -> WARN mapping lives in one place.
    fn location_tlv(&mut self, info: &v1dot2::Info, tlv: &mut Vec<TlvElementOwned>) {
        // Epicenter/radius is a TLV, so it costs nothing when there is no <circle>.
        if let Some(circle) = info
            .areas
            .iter()
            .find(|area| !area.circles.is_empty())
            .map(|area| area.circles[0])
        {
            tlv.push(TlvElementOwned::Circle(WarnCircle::new(
                (circle.center.latitude() * 10_000_000f64) as i32,
                (circle.center.longitude() * 10_000_000f64) as i32,
                (circle.radius * 100f64) as u16,
            )));
        }
        if let Some(p) = info
            .areas
            .iter()
            .find(|area| !area.polygons.is_empty())
            .map(|area| &area.polygons[0])
        {
            let pts: Vec<Coord> = p
                .iter()
                .map(|point| Coord {
                    x: (point.latitude() * 10_000_000f64) as i32 as f64 / 10_000_000f64,
                    y: (point.longitude() * 10_000_000f64) as i32 as f64 / 10_000_000f64,
                })
                .collect();
            let pt_ct = pts.len();
            let ls = LineString::new(pts);
            let mut polygon = geo::Polygon::new(ls, vec![]);
            if pt_ct > 8 {
                polygon = polygon.convex_hull();
            }
            let mut points = polygon.exterior().points().map(|p| p.0).collect::<Vec<_>>();
            // remove closing duplicate
            points.pop();
            // hull may still exceed 8; subsample uniformly
            if points.len() > 8 {
                let step = points.len() as f64 / 8.0;
                points = (0..8).map(|i| points[(i as f64 * step) as usize]).collect();
            }
            if let Ok(poly_tlv) = Polygon::from_points(
                points
                    .iter()
                    .map(|p| PolygonPoint {
                        lat: (p.x * 10_000_000f64) as i32,
                        lon: (p.y * 10_000_000f64) as i32,
                    })
                    .collect::<Vec<PolygonPoint>>()
                    .as_slice(),
            ) {
                tlv.push(TlvElementOwned::Polygon(poly_tlv));
            }
        } else {
            // No polygon: the alert's location lives only in <geocode>. Emit SAME
            // codes rather than fabricating coordinates from a code -> geometry
            // table we do not have.
            let mut codes: Vec<u32> = info
                .areas
                .iter()
                .flat_map(|area| area.geocode.iter())
                .filter(|(name, _)| *name == "SAME")
                .filter_map(|(_, value)| value.trim().parse::<u32>().ok())
                .collect();
            if codes.len() > SAME_CAP {
                self.stats.same_truncated += 1;
                codes.truncate(SAME_CAP);
            }
            if !codes.is_empty()
                && let Ok(same_tlv) = Same::from_codes(&codes)
            {
                tlv.push(TlvElementOwned::Same(same_tlv));
            }
        }
    }

    /// Convert one CAP alert, advancing translator state.
    ///
    /// Returns `None` for message types WARN does not carry and for alerts with
    /// no `<info>` block; such an alert is not recorded in any table, so it can
    /// never be a Replaces referent.
    pub fn convert(&mut self, alert: &v1dot2::Alert) -> Option<AlertOwned> {
        let mut flags = Flags::default();
        // ALERT is the packet type, UPDATE and CANCEL are modifiers on it -- a
        // CAP Update is still an ALERT packet. Setting UPDATE or CANCEL without
        // ALERT yields a packet the decoder rejects outright, since it gates on
        // the ALERT bit before framing the fixed header.
        match alert.message_type {
            v1dot2::MessageType::Update => flags.set_update(true),
            v1dot2::MessageType::Cancel => flags.set_cancel(true),
            v1dot2::MessageType::Alert => {}
            _ => return None,
        }
        flags.set_alert(true);
        let info = alert.info.first()?;

        // NOTE: in production the timestamp MUST be the time the translator sends
        // the alert, and MUST be overwritten on each hop's re-emission. Here it is
        // the CAP <sent> time so the run is reproducible.
        let timestamp_s = Into::<DateTime<FixedOffset>>::into(alert.sent).timestamp() as u64;
        let onset_s = Into::<DateTime<FixedOffset>>::into(info.onset.unwrap_or(alert.sent))
            .timestamp() as u64;
        let expiry_s = Into::<DateTime<FixedOffset>>::into(info.expires.unwrap_or(alert.sent))
            .timestamp() as u64;

        let (event_id, seq) = self.identity(alert, expiry_s);

        // hazard_major maps 1:1 onto CAP <category>. hazard_minor has no table yet
        // for 12 of the 13 majors -- only WarnGeophysicalCategory exists -- so it
        // stays at the per-major "Unknown" slot, 0. See WARN.md {{value-tables}}.
        let hazard_major = info
            .categories
            .first()
            .map(|c| Self::major_of(*c))
            .unwrap_or(0xFF);
        let hazard_minor = 0;
        // Numbering follows the IANA registries WARN.md defines -- 1-based,
        // alphabetical, 0 RESERVED. These previously followed oasiscap::protobuf,
        // whose ordering disagrees with WARN's on almost every value, so a
        // conformant receiver read severity inverted and Evacuate as All Clear.
        let urgency = match info.urgency {
            v1dot2::Urgency::Expected => 1,
            v1dot2::Urgency::Future => 2,
            v1dot2::Urgency::Immediate => 3,
            v1dot2::Urgency::Past => 4,
            v1dot2::Urgency::Unknown => 5,
        };
        let severity = match info.severity {
            v1dot2::Severity::Minor => 1,
            v1dot2::Severity::Moderate => 2,
            v1dot2::Severity::Severe => 3,
            v1dot2::Severity::Extreme => 4,
            v1dot2::Severity::Unknown => 5,
        };
        let certainty = match info.certainty {
            v1dot2::Certainty::Unlikely => 1,
            v1dot2::Certainty::Likely => 2,
            v1dot2::Certainty::Possible => 3,
            v1dot2::Certainty::Observed => 4,
            v1dot2::Certainty::Unknown => 5,
        };
        // <responseType> is repeatable in CAP but WARN has one u8; take the first.
        // In this corpus 992/1000 alerts carry exactly one and 8 carry none; an
        // absent element becomes 9 ("None"), never 0, which is RESERVED(invalid).
        let response = info
            .response_type
            .first()
            .map(|r| match r {
                v1dot2::ResponseType::AllClear => 1,
                v1dot2::ResponseType::Assess => 2,
                v1dot2::ResponseType::Avoid => 3,
                v1dot2::ResponseType::Evacuate => 4,
                v1dot2::ResponseType::Execute => 5,
                v1dot2::ResponseType::Monitor => 6,
                v1dot2::ResponseType::Prepare => 7,
                v1dot2::ResponseType::Shelter => 8,
                v1dot2::ResponseType::None => 9,
            })
            .unwrap_or(9);

        let mut tlv = Vec::new();
        self.location_tlv(info, &mut tlv);
        if let Some(rep) = self.boundary_replaces(alert, event_id) {
            tlv.push(TlvElementOwned::Replaces(rep));
        }

        self.observe_liveness(timestamp_s);

        Some(AlertOwned {
            flags,
            timestamp_s,
            event_id,
            seq,
            hazard_major,
            hazard_minor,
            urgency,
            certainty,
            severity,
            response,
            onset_s,
            expiry_s,
            tlv,
            key_id: 1,
            sig: [0u8; 64],
        })
    }

    /// Record how large the event table would be if it were evicted on expiry.
    /// This is the answer to "is a stateful translator's memory bounded?", so it
    /// is measured rather than assumed.
    fn observe_liveness(&mut self, now_s: u64) {
        let live = self.events.values().filter(|e| e.expiry_s > now_s).count();
        self.stats.peak_live_events = self.stats.peak_live_events.max(live);
        self.stats.distinct_events = self.events.len();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vtec_key_ignores_the_action_code() {
        // NEW -> CON is exactly the transition that must NOT change identity.
        let new = VtecKey::parse("/O.NEW.KAPX.BH.S.0008.190828T1929Z-190829T0400Z/").unwrap();
        let con = VtecKey::parse("/O.CON.KAPX.BH.S.0008.000000T0000Z-190829T0400Z/").unwrap();
        assert_eq!(new, con);
        assert_eq!(new.event_id(), con.event_id());
    }

    #[test]
    fn vtec_key_separates_distinct_events() {
        // The KMSO winter-storm upgrade: a watch and a warning are different events.
        let watch = VtecKey::parse("/O.CON.KMSO.WS.A.0008.190929T0000Z-190930T1200Z/").unwrap();
        let warning = VtecKey::parse("/O.UPG.KMSO.WS.W.0012.190929T1800Z-190930T1200Z/").unwrap();
        assert_ne!(watch.event_id(), warning.event_id());
        // ...and so are the same phenomenon under a different ETN or office.
        let other_etn = VtecKey::parse("/O.CON.KMSO.WS.A.0009.190929T0000Z-190930T1200Z/").unwrap();
        let other_office =
            VtecKey::parse("/O.CON.KLWX.WS.A.0008.190929T0000Z-190930T1200Z/").unwrap();
        assert_ne!(watch.event_id(), other_etn.event_id());
        assert_ne!(watch.event_id(), other_office.event_id());
    }

    #[test]
    fn vtec_key_rejects_malformed_strings() {
        assert!(VtecKey::parse("").is_none());
        assert!(VtecKey::parse("/O.CON.KAPX.BH.S/").is_none());
        assert!(VtecKey::parse("/O.CON.KAPX.BH.S.NOTANUMBER.190829T0400Z-190829T0400Z/").is_none());
        assert!(VtecKey::parse("not vtec at all").is_none());
    }

    /// Build a minimal CAP 1.2 alert carrying an optional VTEC parameter and an
    /// optional <references> list.
    fn cap(identifier: &str, sent: &str, vtec: Option<&str>, refs: &[(&str, &str)]) -> String {
        cap_typed(identifier, sent, "Alert", vtec, refs)
    }

    /// As [`cap`], but with an explicit CAP `<msgType>`.
    fn cap_typed(
        identifier: &str,
        sent: &str,
        msg_type: &str,
        vtec: Option<&str>,
        refs: &[(&str, &str)],
    ) -> String {
        let vtec = vtec
            .map(|v| {
                format!("<parameter><valueName>VTEC</valueName><value>{v}</value></parameter>")
            })
            .unwrap_or_default();
        let references = if refs.is_empty() {
            String::new()
        } else {
            let joined = refs
                .iter()
                .map(|(id, s)| format!("sender@example.com,{id},{s}"))
                .collect::<Vec<_>>()
                .join(" ");
            format!("<references>{joined}</references>")
        };
        [
            r#"<?xml version="1.0" encoding="UTF-8"?>"#.to_string(),
            r#"<alert xmlns="urn:oasis:names:tc:emergency:cap:1.2">"#.to_string(),
            format!("<identifier>{identifier}</identifier>"),
            "<sender>sender@example.com</sender>".to_string(),
            format!("<sent>{sent}</sent>"),
            format!("<status>Actual</status><msgType>{msg_type}</msgType><scope>Public</scope>"),
            references,
            "<info><language>en-US</language><category>Met</category>".to_string(),
            "<event>Test Event</event><urgency>Expected</urgency>".to_string(),
            "<severity>Moderate</severity><certainty>Likely</certainty>".to_string(),
            format!("<effective>{sent}</effective>"),
            "<expires>2019-08-29T00:00:00-04:00</expires>".to_string(),
            vtec,
            "</info></alert>".to_string(),
        ]
        .concat()
    }

    fn parse(xml: &str) -> v1dot2::Alert {
        xml.parse::<v1dot2::Alert>().expect("test CAP must parse")
    }

    fn replaces_of(alert: &AlertOwned) -> Vec<u32> {
        alert
            .tlv
            .iter()
            .find_map(|el| match el {
                TlvElementOwned::Replaces(r) => Some(r.as_slice().to_vec()),
                _ => None,
            })
            .unwrap_or_default()
    }

    #[test]
    fn same_event_updates_share_an_id_and_advance_seq() {
        let mut c = Converter::new();
        let vtec = "/O.NEW.KAPX.BH.S.0008.190828T1929Z-190829T0400Z/";
        let a = c
            .convert(&parse(&cap(
                "MSG-1",
                "2019-08-28T15:29:00-04:00",
                Some(vtec),
                &[],
            )))
            .unwrap();
        let vtec2 = "/O.CON.KAPX.BH.S.0008.000000T0000Z-190829T0400Z/";
        let b = c
            .convert(&parse(&cap(
                "MSG-2",
                "2019-08-28T16:29:00-04:00",
                Some(vtec2),
                &[("MSG-1", "2019-08-28T15:29:00-04:00")],
            )))
            .unwrap();

        assert_eq!(a.event_id, b.event_id, "one event, one id");
        assert_eq!((a.seq, b.seq), (0, 1), "seq advances per event");
        assert!(b.timestamp_s > a.timestamp_s, "ordering is by timestamp");
        // The whole point: the same-event reference costs zero Replaces bytes.
        assert!(replaces_of(&b).is_empty());
        assert_eq!(c.stats.refs_same_event, 1);
        assert_eq!(c.stats.refs_cross_event, 0);
    }

    #[test]
    fn cross_event_reference_is_kept_at_the_boundary() {
        let mut c = Converter::new();
        let watch = c
            .convert(&parse(&cap(
                "WATCH-1",
                "2019-09-29T00:00:00-04:00",
                Some("/O.NEW.KMSO.WS.A.0008.190929T0000Z-190930T1200Z/"),
                &[],
            )))
            .unwrap();
        let warning = c
            .convert(&parse(&cap(
                "WARNING-1",
                "2019-09-29T18:00:00-04:00",
                Some("/O.UPG.KMSO.WS.W.0012.190929T1800Z-190930T1200Z/"),
                &[("WATCH-1", "2019-09-29T00:00:00-04:00")],
            )))
            .unwrap();

        assert_ne!(watch.event_id, warning.event_id);
        assert_eq!(replaces_of(&warning), vec![watch.event_id]);
        assert_eq!(c.stats.refs_cross_event, 1);
    }

    #[test]
    fn many_messages_of_one_prior_event_collapse_to_one_entry() {
        let mut c = Converter::new();
        let prior = "/O.CON.KMSO.WS.A.0008.190929T0000Z-190930T1200Z/";
        for i in 1..=5 {
            c.convert(&parse(&cap(
                &format!("WATCH-{i}"),
                &format!("2019-09-29T0{i}:00:00-04:00"),
                Some(prior),
                &[],
            )));
        }
        let refs: Vec<(String, String)> = (1..=5)
            .map(|i| (format!("WATCH-{i}"), format!("2019-09-29T0{i}:00:00-04:00")))
            .collect();
        let refs: Vec<(&str, &str)> = refs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let upgrade = c
            .convert(&parse(&cap(
                "WARNING-1",
                "2019-09-29T18:00:00-04:00",
                Some("/O.UPG.KMSO.WS.W.0012.190929T1800Z-190930T1200Z/"),
                &refs,
            )))
            .unwrap();

        assert_eq!(
            replaces_of(&upgrade).len(),
            1,
            "5 messages, 1 event, 1 entry"
        );
        assert_eq!(c.stats.refs_cross_event, 5);
    }

    #[test]
    fn unseen_referents_are_dropped_and_counted() {
        let mut c = Converter::new();
        let a = c
            .convert(&parse(&cap(
                "MSG-1",
                "2019-08-28T15:29:00-04:00",
                Some("/O.NEW.KAPX.BH.S.0008.190828T1929Z-190829T0400Z/"),
                &[("NEVER-SEEN", "2019-08-01T00:00:00-04:00")],
            )))
            .unwrap();
        assert!(replaces_of(&a).is_empty());
        assert_eq!(c.stats.refs_unresolvable, 1);
        assert_eq!(c.stats.alerts_emitting_replaces, 0);
    }

    #[test]
    fn alerts_without_vtec_fall_back_to_per_message_identity() {
        let mut c = Converter::new();
        let a = c
            .convert(&parse(&cap(
                "MSG-1",
                "2019-08-28T15:29:00-04:00",
                None,
                &[],
            )))
            .unwrap();
        let b = c
            .convert(&parse(&cap(
                "MSG-2",
                "2019-08-28T16:29:00-04:00",
                None,
                &[],
            )))
            .unwrap();
        assert_ne!(a.event_id, b.event_id);
        assert_eq!((a.seq, b.seq), (0, 0));
        assert_eq!(c.stats.no_vtec, 2);
        assert_eq!(c.stats.no_vtec_with_refs, 0);
    }

    #[test]
    fn live_event_count_tracks_expiry() {
        let mut c = Converter::new();
        // Two events, both expiring 2019-08-29T00:00 (the fixture's <expires>).
        c.convert(&parse(&cap(
            "A-1",
            "2019-08-28T15:00:00-04:00",
            Some("/O.NEW.KAPX.BH.S.0008.190828T1900Z-190829T0400Z/"),
            &[],
        )));
        c.convert(&parse(&cap(
            "B-1",
            "2019-08-28T16:00:00-04:00",
            Some("/O.NEW.KAPX.SC.Y.0009.190828T2000Z-190829T0400Z/"),
            &[],
        )));
        assert_eq!(c.stats.distinct_events, 2);
        assert_eq!(c.stats.peak_live_events, 2);

        // A third alert sent after both expired: peak stays, live drops.
        c.convert(&parse(&cap(
            "C-1",
            "2019-08-30T12:00:00-04:00",
            Some("/O.NEW.KAPX.FW.W.0010.190830T1600Z-190829T0400Z/"),
            &[],
        )));
        assert_eq!(c.stats.distinct_events, 3);
        assert_eq!(c.stats.peak_live_events, 2, "peak is a high-water mark");
    }

    /// Encode and sign through the real encoder, then decode and verify the
    /// bytes back. Anything a receiver would reject shows up here as an `Err`.
    fn round_trip(alert: &AlertOwned) -> Result<warn_proto::AlertOwned, String> {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let mut tlv = warn_proto::TlvBuilder::new();
        for el in &alert.tlv {
            let _ = match el {
                TlvElementOwned::Unused => tlv.unused(),
                TlvElementOwned::HazardName(s) => tlv.hazard_name(s),
                TlvElementOwned::Polygon(p) => tlv.polygon(p.as_slice()),
                TlvElementOwned::Replaces(r) => tlv.replaces(r.as_slice()),
                TlvElementOwned::Same(sm) => tlv.same(sm.as_slice()),
                TlvElementOwned::Circle(c) => tlv.circle(c),
            };
        }
        let blob = tlv.into_bytes();
        let bytes = warn_proto::Alert {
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
        }
        .to_bytes(&sk);

        let ancestral = warn_proto::AncestralWarn::try_from(bytes.as_slice())
            .map_err(|e| format!("framing: {e}"))?;
        match ancestral.upgrade_with(sk.verifying_key()) {
            Ok(warn_proto::WarnPacket::Alert(a)) => Ok(a.into()),
            Err(e) => Err(format!("upgrade: {e}")),
        }
    }

    /// UPDATE and CANCEL are modifier bits on an ALERT packet, not alternative
    /// packet types: WARN.md's flag table makes bit 0 (the MSB) "this is an
    /// ALERT packet" and nests CANCEL semantics under the ALERT packet section,
    /// and `kind` -- the actual type discriminant -- exists only on non-ALERT
    /// packets. Emitting UPDATE or CANCEL without ALERT therefore produces a
    /// packet no receiver will decode.
    #[test]
    fn update_and_cancel_packets_carry_the_alert_bit_and_decode() {
        for (msg_type, is_update, is_cancel) in [
            ("Alert", false, false),
            ("Update", true, false),
            ("Cancel", false, true),
        ] {
            let mut c = Converter::new();
            let converted = c
                .convert(&parse(&cap_typed(
                    "MSG-1",
                    "2019-08-28T15:29:00-04:00",
                    msg_type,
                    Some("/O.NEW.KAPX.BH.S.0008.190828T1929Z-190829T0400Z/"),
                    &[],
                )))
                .unwrap_or_else(|| panic!("{msg_type} must convert"));

            assert!(
                converted.flags.is_alert(),
                "{msg_type} must set the ALERT type bit"
            );
            assert_eq!(converted.flags.is_update(), is_update, "{msg_type} UPDATE");
            assert_eq!(converted.flags.is_cancel(), is_cancel, "{msg_type} CANCEL");

            let decoded = round_trip(&converted)
                .unwrap_or_else(|e| panic!("{msg_type} must decode and verify: {e}"));
            assert_eq!(decoded.flags, converted.flags, "{msg_type} flags survive");
            assert_eq!(decoded.event_id, converted.event_id);
            assert_eq!(decoded.seq, converted.seq);
        }
    }
}
